import assert from "node:assert/strict";
import { readFile, writeFile, mkdir, open } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Script } from "node:vm";
import { performance } from "node:perf_hooks";
import { fresh, isolate, removeOwned, sources, hash, baselineDigest, evidenceRoot, root } from "../common.ts";

const outputName = process.argv[2] ?? "same-core-applications-01.json";
if (!/^same-core-applications-\d\d\.json$/u.test(outputName)) throw new Error("new numbered evidence basename required");
await mkdir(evidenceRoot, { recursive: true });
const reservedOutput = await open(join(evidenceRoot, outputName), "wx", 0o600);
const directory = await fresh("applications");
await isolate(directory);
const { Kernel } = await import("@self/kernel");
const inputPaths = ["experiments/phase2/common.ts", "experiments/phase2/applications/PROTOCOL.md", "experiments/phase2/applications/TYPECHECK-01.md", "experiments/phase2/applications/CORRECTION-02.md", "experiments/phase2/applications/run.ts"];
const sourceBefore = await sources(inputPaths);
const coreEntry = fileURLToPath(import.meta.resolve("@self/kernel"));
const coreHashBefore = hash(await readFile(coreEntry));
const modelId = "Qwen3.8-Flash-Next-oQ5e-WLSRefit-MTP";
const baseURL = "http://127.0.0.1:8000/v1/chat/completions";
const manifests: unknown[] = [];
const applications: any[] = [];
const expectedWorker = "phase2-app-worker";
let liveCalls = 0;

function authorizationModule() {
  return {
    manifest: {
      manifestVersion: "0.1", id: "org.phase2.application-policy", version: "0.1.0",
      description: "Fixture principal and operation allowlist", classification: "authorization", priority: 1,
      contract: { api: "self.kernel", range: ">=0.1.0 <0.2.0", profile: "milestone-policy.v1" },
      runtime: { kind: "in-process", trustClass: "trusted-native" }, provides: ["policy.evaluate.v1"], requires: [],
      permissions: { required: [], optional: [] }, lifecycle: { activateOn: ["run.start"], reloadDuringRun: false },
      failure: { crash: "deny", decisionTimeout: "deny", protocolError: "deny" },
      limits: { decisionTimeoutMs: 1000, maxConcurrentDecisions: 1 },
      provenance: { license: "Apache-2.0", sourceRevision: "phase2-applications-v1", artifactDigest: "unverified:fixture-source-hashed-in-report" },
    },
    async init() {}, async shutdown() {},
    async handle(_id: string, input: any) {
      return input.kind === "tool" && input.worker.identity === expectedWorker &&
        input.action.kind === "write" && ["marker", "candidate", "response"].includes(input.action.payload.operation)
        ? { kind: "allow" }
        : { kind: "deny", reason: "fixture principal or operation is not authorized" };
    },
  };
}

async function application(name: string, body: (ctx: any) => Promise<void>) {
  const observation: any = { name, coreEntrySha256: coreHashBefore, status: "NOT_RUN", effects: [], providerRequests: [], assertions: [] };
  applications.push(observation);
  const appDir = join(directory, name);
  const module = authorizationModule();
  manifests.push({ application: name, core: "@self/kernel@0.1.0", authorization: module.manifest,
    optional: name === "deterministic" ? [] : name === "chat" ? ["local-openai-compatible-provider"]
      : ["local-openai-compatible-provider", "@earendil-works/pi-agent-core@1.7.0", "fixture-write-tool"] });
  let actionNumber = 0;
  const queryModel = async (request: any) => {
    if (++liveCalls > 5) throw new Error("local inference submission ceiling reached");
    assert.equal(request.model, modelId);
    const started = performance.now();
    const entry: any = { requestedModel: modelId, promptSha256: hash(JSON.stringify(request)), status: "submitted",
      mediation: "optional-application-provider; not a Kernel tool effect" };
    observation.providerRequests.push(entry);
    const response = await fetch(baseURL, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(request),
      signal: AbortSignal.timeout(120000),
    });
    assert.equal(response.status, 200);
    const answer = await response.json() as any;
    entry.responseModel = answer.model;
    entry.modelExact = answer.model === modelId;
    entry.usage = answer.usage ?? null;
    entry.durationMs = performance.now() - started;
    entry.responseSha256 = hash(JSON.stringify(answer));
    entry.status = "completed";
    assert.equal(entry.modelExact, true);
    return answer;
  };
  const openKernel = () => Kernel.open({
    kernelId: `phase2-${name}`, stateDir: appDir,
    toolExecutor: async (action: any, run: any) => {
      assert.equal(run.workerIdentity, expectedWorker);
      assert.equal(action.kind, "write");
      if (action.payload.operation === "marker") {
        await writeFile(join(appDir, "marker.txt"), "phase2-marker", { flag: "wx" });
        observation.effects.push({ kind: "marker", actionId: action.actionId });
        return { actionId: action.actionId, status: "succeeded", detail: "marker" };
      }
      if (action.payload.operation === "candidate") {
        const source = action.payload.source;
        assert.equal(typeof source, "string");
        assert(source.length < 8192);
        await writeFile(join(appDir, "candidate.ts"), source, { flag: "wx" });
        observation.effects.push({ kind: "candidate-write", sha256: hash(source) });
        return { actionId: action.actionId, status: "succeeded", detail: hash(source) };
      }
      if (action.payload.operation === "response") {
        assert.equal(typeof action.payload.text, "string");
        await writeFile(join(appDir, "response.txt"), action.payload.text, { flag: "wx" });
        observation.effects.push({ kind: "response-publication", sha256: hash(action.payload.text) });
        return { actionId: action.actionId, status: "succeeded" };
      }
      throw new Error("unsupported fixture write");
    },
  });
  let kernel = openKernel();
  try {
    kernel.registerModule(module as any);
    kernel.createRun({ runId: "wrong", workerKernelId: "wrong", workerIdentity: "wrong-principal", roles: ["worker"] });
    const wrong = await kernel.executeTool({ runId: "wrong", action: { actionId: "wrong-write", kind: "write", payload: { operation: "marker" } } });
    assert.equal(wrong.status, "denied");
    assert.equal(observation.effects.length, 0);
    assert.equal(observation.providerRequests.length, 0);
    observation.assertions.push("wrong-principal-no-effect");
    // A native kernel host binds one current run while its extensions are active.
    // A fresh kernel session is required, not a bypass of that lifecycle rule.
    await kernel.close();
    kernel = openKernel();
    kernel.registerModule(authorizationModule() as any);
    const runId = `run-${name}`;
    kernel.createRun({ runId, workerKernelId: `phase2-${name}`, workerIdentity: expectedWorker, roles: ["worker"] });
    const perform = async (kind: "write", payload: any, actionId = `${name}-${++actionNumber}`) => {
      const outcome = await kernel.executeTool({ runId, action: { actionId, kind, payload } });
      assert.equal(outcome.status, "succeeded");
      return { outcome };
    };
    await body({ kernel, runId, observation, appDir, perform, queryModel });
    observation.eventTypes = kernel.events(runId).map((event: any) => event.type);
    observation.status = "PASS";
  } catch (error) {
    observation.status = "FAIL";
    observation.error = error instanceof Error ? error.message : String(error);
  } finally { await kernel.close(); }
}

try {
  await application("deterministic", async ({ perform, observation, appDir }: any) => {
    await perform("write", { operation: "marker" }, "marker-once");
    const replay = await perform("write", { operation: "marker" }, "marker-once");
    assert.equal(replay.outcome.alreadyApplied, true);
    assert.equal(observation.effects.length, 1);
    assert.equal(await readFile(join(appDir, "marker.txt"), "utf8"), "phase2-marker");
    observation.assertions.push("marker-observed-once", "replay-deduplicated", "zero-inference");
  });

  await application("chat", async ({ perform, observation, queryModel, appDir }: any) => {
    const answer = await queryModel({
      model: modelId, stream: false, temperature: 0, max_tokens: 96,
      messages: [{ role: "user", content: "Reply with exactly PHASE2_CHAT_OK and no other text." }],
      chat_template_kwargs: { enable_thinking: false },
    });
    const text = answer.choices?.[0]?.message?.content ?? "";
    observation.responseText = text;
    assert.equal(text.trim(), "PHASE2_CHAT_OK");
    await perform("write", { operation: "response", text });
    assert.equal(await readFile(join(appDir, "response.txt"), "utf8"), text);
    observation.assertions.push("real-local-turn", "exact-response", "core-mediated-response-publication");
  });

  await application("coding", async ({ perform, observation, appDir, queryModel }: any) => {
    const { runAgentLoop } = await import("@earendil-works/pi-agent-core");
    const { createAssistantMessageEventStream } = await import("@earendil-works/pi-ai");
    const { Type } = await import("typebox");
    const model = { provider: "local-omlx", id: modelId, api: "openai-completions", name: "Local Qwen", reasoning: false,
      contextWindow: 200000, maxTokens: 1024, input: ["text"], cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } };
    let turns = 0;
    const events: string[] = [];
    const streamFn = async (_model: any, context: any) => {
      if (++turns > 3) throw new Error("coding request ceiling reached");
      const messages = context.messages.map((m: any) => {
        if (m.role === "toolResult") return { role: "tool", tool_call_id: m.toolCallId,
          content: m.content.filter((p: any) => p.type === "text").map((p: any) => p.text).join("\n") };
        const content = typeof m.content === "string" ? m.content : m.content.filter((p: any) => p.type === "text").map((p: any) => p.text).join("\n");
        const toolCalls = Array.isArray(m.content) ? m.content.filter((p: any) => p.type === "toolCall") : [];
        return { role: m.role, content, ...(toolCalls.length ? { tool_calls: toolCalls.map((p: any) => ({
          id: p.id, type: "function", function: { name: p.name, arguments: JSON.stringify(p.arguments) },
        })) } : {}) };
      });
      const answer = await queryModel({ model: modelId, messages, stream: false,
        temperature: 0, max_tokens: 1024, chat_template_kwargs: { enable_thinking: false },
        tools: [{ type: "function", function: { name: "write_candidate", description: "Write the one TypeScript candidate file",
          parameters: { type: "object", properties: { source: { type: "string" } }, required: ["source"], additionalProperties: false } } }],
      });
      const choice = answer.choices?.[0];
      const content: any[] = [];
      if (choice?.message?.content) content.push({ type: "text", text: choice.message.content });
      for (const call of choice?.message?.tool_calls ?? []) content.push({ type: "toolCall", id: call.id,
        name: call.function.name, arguments: JSON.parse(call.function.arguments) });
      const stopReason = content.some(p => p.type === "toolCall") ? "toolUse" : choice?.finish_reason === "length" ? "length" : "stop";
      const message = { role: "assistant", content, api: model.api, provider: model.provider, model: model.id, stopReason,
        timestamp: Date.now(), usage: { input: answer.usage?.prompt_tokens ?? 0, output: answer.usage?.completion_tokens ?? 0,
          totalTokens: answer.usage?.total_tokens ?? 0, cacheRead: 0, cacheWrite: 0,
          cost: { input: 0, output: 0, total: 0, cacheRead: 0, cacheWrite: 0 } } };
      const stream = createAssistantMessageEventStream();
      stream.push({ type: "done", reason: stopReason, message } as any);
      return stream;
    };
    await runAgentLoop([{ role: "user", content: [{ type: "text", text:
      "Implement export function sumSquares(values: number[]): number in TypeScript. It returns the sum of each value squared, including decimals and negative numbers. Call write_candidate exactly once with the complete source, then say Done. No imports, external calls or extra files." }], timestamp: Date.now() }],
    { messages: [], tools: [{ name: "write_candidate", label: "Write candidate", description: "Write only the disposable candidate.ts",
      parameters: Type.Object({ source: Type.String() }, { additionalProperties: false }),
      async execute(_id: string, args: any) {
        await perform("write", { operation: "candidate", source: args.source });
        return { content: [{ type: "text", text: "Candidate file saved. Say Done without another tool call." }], details: {} };
      } }] },
    { model, convertToLlm: (messages: any) => messages, toolExecution: "sequential" } as any,
    (event: any) => { events.push(event.type); }, AbortSignal.timeout(240000), streamFn as any);
    observation.agentEvents = events;
    const source = await readFile(join(appDir, "candidate.ts"), "utf8");
    observation.candidateSource = source;
    assert(!/\b(?:import|require|process|globalThis|eval)\b/u.test(source));
    const ts = await import("typescript");
    const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
    const vectors = [[], [1, 2, 3], [-1, 2], [0, 0], [1.5, -2], [-3, -4], [10], [0.1, 0.2]];
    const expected = vectors.map(v => v.reduce((sum, n) => sum + n * n, 0));
    const sandbox: any = { exports: {}, answers: undefined };
    new Script(compiled + `\nanswers = ${JSON.stringify(vectors)}.map(v => exports.sumSquares(v));`)
      .runInNewContext(sandbox, { timeout: 500 });
    const actual = JSON.parse(JSON.stringify(sandbox.answers));
    actual.forEach((value: number, index: number) => assert(Math.abs(value - expected[index]!) < 1e-10));
    observation.checks = { passed: vectors.length, total: vectors.length, expected, actual };
    assert.equal(observation.effects.filter((e: any) => e.kind === "candidate-write").length, 1);
    observation.assertions.push("actual-upstream-agent-loop", "real-local-model", "core-mediated-file-effects", "independent-artifact-checks");
  });
} finally {
  const after = await sources(inputPaths);
  const sourceUnchanged = JSON.stringify(sourceBefore) === JSON.stringify(after);
  const coreHashAfter = hash(await readFile(coreEntry));
  const report = {
    experiment: "phase2-H3-same-core-applications", result: applications.every(a => a.status === "PASS") ? "PASS" : "PARTIAL",
    recordedAt: new Date().toISOString(), environment: { platform: process.platform, arch: process.arch, node: process.version },
    provenance: { baselineDigest, corePackage: "@self/kernel@0.1.0", coreEntrySha256Before: coreHashBefore,
      coreEntrySha256After: coreHashAfter, sameCore: coreHashBefore === coreHashAfter, sourceUnchanged, files: sourceBefore },
    manifests, applications, liveLocalCalls: liveCalls, additionalHostedCalls: 0,
    billing: "local inference; usage comes from local HTTP response, not a cloud bill",
    claimBoundary: ["trusted native compositions, not sandboxed", "SQLite remains mandatory in the unchanged baseline",
      "optional model provider is application-direct, not a standardized or kernel-mediated model-call interface",
      "not foreign loop replacement in installed OpenCode", "one bounded coding task, no quality advantage claim"],
  };
  const serialized = (JSON.stringify(report, null, 2) + "\n").replaceAll(root, "<phase2-checkout>")
    .replace(/\/(?:Users|home)\/[^\s"']+/gu, "<local-path>")
    .replace(/\/(?:private\/)?var\/folders\/[^\s"']+/gu, "<temporary-path>");
  await reservedOutput.writeFile(serialized); await reservedOutput.sync(); await reservedOutput.close();
  console.log(JSON.stringify({ recorded: `evidence/phase2/2026-12-03/${outputName}`, result: report.result, localCalls: liveCalls, sha256: hash(serialized) }));
  await removeOwned(directory);
}
