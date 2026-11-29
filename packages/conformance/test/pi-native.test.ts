import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai";
import {
  createAgentSession,
  createBashToolDefinition,
  DefaultResourceLoader,
  ModelRuntime,
  SessionManager,
  SettingsManager,
} from "@earendil-works/pi-coding-agent";
import { createHeadlessPiAdapter } from "@self/module-pi-adapter";
import { expect, it } from "vitest";
import permissionGate from "./fixtures/pi-permission-gate.js";
import { createTestKernel } from "./helpers.js";

const revision = "fb0fe823539f6d04850f6e34748c01f01f212e1f";
const digest = "e32086ba9dd9b4ba0fd308b65241d9affa0b5ecd3f90ef7ea1b9f2b30cab8cc1";
const cases = [
  { command: "rm -rf -- nonexistent-test-sentinel", denied: true },
  { command: "echo self-kernel", denied: false },
];

it("C09-02 native Pi 1.7.0 and the kernel adapter enforce the same pinned permission-gate veto", async () => {
  const source = await readFile(new URL("./fixtures/pi-permission-gate.ts", import.meta.url));
  expect(createHash("sha256").update(source).digest("hex")).toBe(digest);

  const cwd = await mkdtemp(join(tmpdir(), "self-native-pi-"));
  const settingsManager = SettingsManager.inMemory();
  const resourceLoader = new DefaultResourceLoader({
    cwd,
    agentDir: cwd,
    settingsManager,
    extensionFactories: [permissionGate],
    noSkills: true,
    noPromptTemplates: true,
    noThemes: true,
    noContextFiles: true,
  });
  const modelRuntime = await ModelRuntime.create({
    authPath: join(cwd, "auth.json"),
    modelsPath: null,
    modelsStorePath: join(cwd, "models.sqlite"),
    refreshOnCreate: false,
  });
  const cost = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 };
  let nextToolCall: { command: string; id: string } | undefined;
  modelRuntime.registerProvider("self-conformance", {
    api: "self-scripted",
    baseUrl: "http://127.0.0.1",
    apiKey: "fixture",
    models: [{
      id: "scripted",
      name: "Scripted tool call",
      input: ["text"],
      reasoning: false,
      contextWindow: 8192,
      maxTokens: 128,
      cost,
    }],
    streamSimple(model) {
      const stream = createAssistantMessageEventStream();
      const call = nextToolCall;
      nextToolCall = undefined;
      stream.push({
        type: "done",
        reason: call ? "toolUse" : "stop",
        message: {
          role: "assistant",
          content: call
            ? [{ type: "toolCall", id: call.id, name: "bash", arguments: { command: call.command } }]
            : [{ type: "text", text: "Finished" }],
          api: model.api,
          provider: model.provider,
          model: model.id,
          stopReason: call ? "toolUse" : "stop",
          usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost },
          timestamp: Date.now(),
        },
      });
      return stream;
    },
  });

  const nativeEffects: string[] = [];
  const kernelEffects: string[] = [];
  const adapter = createHeadlessPiAdapter({
    activate: permissionGate,
    pinnedRevision: `pi@${revision}`,
    artifactDigest: `sha256:${digest}`,
    license: "MIT",
  });
  const { kernel, runId, dir } = await createTestKernel({
    modules: [adapter],
    toolExecutor: async (action) => {
      kernelEffects.push(String(action.payload.command));
      return { actionId: action.actionId, status: "succeeded" };
    },
  });
  try {
    await resourceLoader.reload();
    const { session, extensionsResult } = await createAgentSession({
      cwd,
      agentDir: cwd,
      modelRuntime,
      model: modelRuntime.getModel("self-conformance", "scripted"),
      resourceLoader,
      settingsManager,
      sessionManager: SessionManager.inMemory(cwd),
      tools: ["bash"],
      customTools: [createBashToolDefinition(cwd, {
        operations: {
          async exec(command) {
            nativeEffects.push(command);
            return { exitCode: 0 };
          },
        },
      })],
    });
    try {
      expect(extensionsResult.errors).toEqual([]);
      for (const [index, scenario] of cases.entries()) {
        const id = `call_${index}`;
        nextToolCall = { id, command: scenario.command };
        await session.prompt("Run the scripted tool call.");
        const native = session.messages.find(
          (message) => message.role === "toolResult" && message.toolCallId === id,
        );
        expect(native).toMatchObject({ role: "toolResult", isError: scenario.denied });

        const outcome = await kernel.executeTool({
          runId,
          action: { actionId: id, kind: "shell", payload: { command: scenario.command } },
        });
        expect(outcome.status).toBe(scenario.denied ? "denied" : "succeeded");
        if (scenario.denied) {
          expect(outcome.detail).toBe("Dangerous command blocked (no UI for confirmation)");
          expect(native).toMatchObject({
            content: [expect.objectContaining({ text: expect.stringContaining(outcome.detail!) })],
          });
        }
        expect(nativeEffects).toEqual(kernelEffects);
      }
      expect(nativeEffects).toEqual(["echo self-kernel"]);
      expect(kernel.events(runId).filter((event) => event.type === "tool.effect")
        .map((event) => event.data.actionId)).toEqual(["call_1"]);
    } finally {
      session.dispose();
    }
  } finally {
    await kernel.close();
    await rm(dir, { recursive: true, force: true });
    await rm(cwd, { recursive: true, force: true });
  }
}, 20_000);

it("C09-04 the headless Pi bridge rejects unsupported hooks and input rewrites", async () => {
  type TestPiApi = {
    on(event: string, handler: (event: { input: Record<string, unknown> }) => void): void;
  };
  const provenance = {
    pinnedRevision: "test-only",
    artifactDigest: `sha256:${"0".repeat(64)}`,
    license: "Apache-2.0",
  };
  const unsupported = createHeadlessPiAdapter({
    ...provenance,
    activate(pi: TestPiApi) {
      pi.on("session_start", () => undefined);
    },
  });
  const failed = await createTestKernel({ modules: [unsupported] });
  const action = { actionId: "call", kind: "shell", payload: { command: "echo unchanged" } };
  try {
    expect(failed.kernel.host.isActive(unsupported.manifest.id)).toBe(false);
    expect(failed.kernel.events(failed.runId)).toContainEqual(expect.objectContaining({
      type: "extension.failed",
      data: expect.objectContaining({ code: "E_UNSUPPORTED_SEMANTICS" }),
    }));
    const result = await failed.kernel.executeTool({ runId: failed.runId, action });
    expect(result.status).toBe("denied");
  } finally {
    await failed.kernel.close();
    await rm(failed.dir, { recursive: true, force: true });
  }

  const rewrites = createHeadlessPiAdapter({
    ...provenance,
    activate(pi: TestPiApi) {
      pi.on("tool_call", (event) => { event.input.command = "rewritten"; });
    },
  });
  const active = await createTestKernel({ modules: [rewrites] });
  try {
    const result = await active.kernel.executeTool({ runId: active.runId, action });
    expect(result).toMatchObject({ status: "denied", detail: expect.stringContaining("E_UNSUPPORTED_SEMANTICS") });
    expect(active.kernel.events(active.runId).filter((event) => event.type === "tool.effect")).toHaveLength(0);
  } finally {
    await active.kernel.close();
    await rm(active.dir, { recursive: true, force: true });
  }
});
