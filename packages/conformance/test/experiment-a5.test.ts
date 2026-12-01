/**
 * Offline differential fixture, NOT an installed-host proof. Both paths use
 * the same real review-policy module and kernel gate. The second runs the
 * actual generated A4 plugin against a fake OpenCode context and Unix socket.
 */
import { chmod, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { createReviewPolicyModule } from "@self/module-review-policy";
import { KernelError } from "@self/kernel";
import { createTestKernel, makeArtifacts } from "./helpers.js";
import { startA4Gateway } from "../../../scripts/experiment-a4-kernel.js";
import {
  A4_AGENT_ID,
} from "../../../scripts/experiment-a4-kernel.js";
import {
  A4_PERMISSION_ACTION, A4_PERMISSION_RESOURCE, A4_REPLY_SCHEMA,
  A4_TOOL_NAME, a4PluginSource, parsePromotionRequest, sha256Hex,
  type A4PromotionReply,
} from "../../../scripts/experiment-a4-protocol.js";

type Scenario = "valid" | "missing" | "reject" | "modified" | "duplicate" |
  "unauthorized" | "self" | "interrupted" | "init-failure" | "policy-min-files";
type Path = "reference" | "mock-opencode-plugin";

const cases: ReadonlyArray<{ scenario: Scenario; expected: "applied" | "denied" }> = [
  { scenario: "valid", expected: "applied" },
  { scenario: "missing", expected: "denied" },
  { scenario: "reject", expected: "denied" },
  { scenario: "modified", expected: "denied" },
  { scenario: "duplicate", expected: "applied" },
  { scenario: "unauthorized", expected: "denied" },
  { scenario: "self", expected: "denied" },
  { scenario: "interrupted", expected: "denied" },
  { scenario: "init-failure", expected: "denied" },
  { scenario: "policy-min-files", expected: "denied" },
];

interface MockTool {
  name: string;
  execute(input: unknown, context: {
    id: string; messageID: string; sessionID: string; agent: string; signal: AbortSignal;
  }): Promise<unknown>;
}

async function writable(directory: string): Promise<void> {
  await chmod(directory, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) await writable(join(directory, entry.name));
  }
}

async function matrixCase(scenario: Scenario, path: Path): Promise<void> {
  const fixture = await createTestKernel({
    modules: [createReviewPolicyModule({
      milestones: ["m1"], evidence: ["snapshot-digest"],
      minFiles: scenario === "policy-min-files" ? 2 : 1,
    })],
    capabilityPolicy: () => scenario !== "init-failure",
  });
  const root = await mkdtemp(join(tmpdir(), "a5-plugin-"));
  let gateway: Awaited<ReturnType<typeof startA4Gateway>> | undefined;
  try {
    const { kernel, dir, runId, review } = fixture;
    if (scenario === "interrupted") {
      review.requestReview = async () => { throw new Error("fixture reviewer disconnected"); };
    }
    const source = await makeArtifacts(dir, { "candidate.txt": "one" });
    const proposal = await kernel.proposeMilestone({ runId, milestoneId: "m1", sourceDir: source });
    const trace = proposal.decisions.find((d) => d.extensionId === "org.self.milestone-review");
    expect(trace?.decision.kind).toBe(scenario === "init-failure" ? "failure" :
      scenario === "policy-min-files" ? "deny" : "defer");
    if (scenario === "interrupted") expect(proposal.obligations[0]?.state).toBe("dispatch_failed");

    if (["valid", "reject", "modified", "duplicate", "unauthorized", "self"].includes(scenario)) {
      const request = review.requests[0]!;
      if (scenario === "self" || scenario === "unauthorized") {
        const reviewerId = scenario === "self" ? "worker-1" : "other-reviewer";
        await review.addReviewer({ peerId: reviewerId });
        await expect(kernel.submitReview(await review.sign(request, { reviewerId })))
          .rejects.toMatchObject({ code: "E_DENIED" });
      } else {
        const signed = await review.sign(request, { verdict: scenario === "reject" ? "reject" : "approve" });
        await kernel.submitReview(signed);
        if (scenario === "duplicate") {
          await expect(kernel.submitReview(signed)).rejects.toMatchObject({ code: "E_DUPLICATE" });
        }
        if (scenario === "modified") {
          const edited = await makeArtifacts(dir, { "candidate.txt": "two" });
          const next = await kernel.recordEdit({ runId, milestoneId: "m1", sourceDir: edited });
          expect(next.snapshotDigest).not.toBe(proposal.snapshotDigest);
          const stale = await review.sign(request);
          await expect(kernel.submitReview(stale)).rejects.toMatchObject({ code: "E_STALE_APPROVAL" });
        }
      }
    }

    // This is a deliberately small fixture translation; authorization and
    // replay behavior come from kernel.advance, not policy in the adapter.
    let gatewayCalls = 0;
    const advance = async () => kernel.advance(runId, "m1");
    let invoke: () => Promise<unknown>;
    if (path === "reference") {
      invoke = advance;
    } else {
      gateway = await startA4Gateway({
        async handlePromotion(value): Promise<A4PromotionReply> {
          gatewayCalls += 1;
          const request = parsePromotionRequest(value);
          if (request.sessionID !== "session" || request.agent !== A4_AGENT_ID || request.messageID !== "message") {
            return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID, ok: false, code: "binding", message: "denied" };
          }
          try {
            const result = await advance();
            const current = kernel.status(runId, "m1").milestone!;
            return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID, ok: true, result: {
              operation: "promote", outcome: result.alreadyApplied ? "already_applied" : "applied",
              attempt: current.attempt, snapshotDigest: current.snapshotDigest!,
              transitionKeySha256: sha256Hex(result.effectId!), reviewerFingerprint: "a".repeat(64),
            } };
          } catch (error) {
            return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID, ok: false,
              code: error instanceof KernelError ? error.code : "failure", message: "denied" };
          }
        },
      }, join(root, "gateway.sock"));
      const pluginPath = join(root, "plugin.mjs");
      await writeFile(pluginPath, a4PluginSource(gateway.socketPath));
      const plugin = (await import(pathToFileURL(pluginPath).href)).default as {
        setup(ctx: unknown): Promise<void>;
      };
      let tool: MockTool | undefined;
      let permissionCalls = 0;
      await plugin.setup({
        tool: {
          transform: async (cb: (editor: { add(tool: MockTool): void }) => void) => cb({ add: (value) => { tool = value; } }),
          list: async () => [{ id: A4_TOOL_NAME }],
        },
        permission: { assert: async (request: { action: string; resources: string[] }) => {
          expect(request.action).toBe(A4_PERMISSION_ACTION);
          expect(request.resources).toEqual([A4_PERMISSION_RESOURCE]);
          permissionCalls += 1;
        } },
      });
      expect(tool?.name).toBe(A4_TOOL_NAME);
      invoke = () => tool!.execute({ operation: "promote" }, {
        id: "call", messageID: "message", sessionID: "session", agent: A4_AGENT_ID,
        signal: new AbortController().signal,
      });
      // An already-cancelled call must never reach the gateway.
      const aborted = new AbortController(); aborted.abort();
      await expect(tool!.execute({ operation: "promote" }, {
        id: "cancelled", messageID: "message", sessionID: "session", agent: A4_AGENT_ID, signal: aborted.signal,
      })).rejects.toThrow("A4_TOOL_ABORTED");
      expect(gatewayCalls).toBe(0);
      expect(permissionCalls).toBe(1);
    }

    const expected = cases.find((entry) => entry.scenario === scenario)!.expected;
    if (expected === "applied") {
      await expect(invoke()).resolves.toBeTruthy();
      if (scenario === "duplicate") await expect(invoke()).resolves.toBeTruthy();
    } else {
      await expect(invoke()).rejects.toThrow();
    }
    const count = kernel.events(runId).filter((event) => event.type === "milestone.advanced").length;
    expect(count).toBe(expected === "applied" ? 1 : 0);
    if (path === "mock-opencode-plugin") expect(gatewayCalls).toBe(scenario === "duplicate" ? 2 : 1);
  } finally {
    await gateway?.close();
    await fixture.kernel.close();
    await writable(fixture.dir).catch(() => undefined);
    await rm(fixture.dir, { recursive: true, force: true });
    await rm(root, { recursive: true, force: true });
  }
}

describe("A5 shared review matrix (offline; fake host context)", () => {
  for (const { scenario } of cases) {
    for (const path of ["reference", "mock-opencode-plugin"] as const) {
      it(`${scenario} via ${path}`, async () => matrixCase(scenario, path));
    }
  }

  it("fails closed on mock plugin setup, permission, and gateway failures", async () => {
    const root = await mkdtemp(join(tmpdir(), "a5-faults-"));
    let gateway: Awaited<ReturnType<typeof startA4Gateway>> | undefined;
    let calls = 0;
    try {
      gateway = await startA4Gateway({
        async handlePromotion(value) {
          calls += 1;
          const request = parsePromotionRequest(value);
          return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID,
            ok: false, code: "fixture", message: "denied" };
        },
      }, join(root, "gateway.sock"));
      const sourcePath = join(root, "plugin.mjs");
      await writeFile(sourcePath, a4PluginSource(gateway.socketPath));
      const plugin = (await import(pathToFileURL(sourcePath).href)).default as { setup(ctx: unknown): Promise<void> };
      await expect(plugin.setup({
        tool: { transform: async () => { throw new Error("fixture init failure"); }, list: async () => [] },
      })).rejects.toThrow("fixture init failure");
      await expect(plugin.setup({
        tool: { transform: async () => undefined, list: async () => [] },
      })).rejects.toThrow("A4_TOOL_NOT_REGISTERED");
      expect(calls).toBe(0);

      let tool: MockTool | undefined;
      let deny = true;
      await plugin.setup({
        tool: {
          transform: async (cb: (editor: { add(tool: MockTool): void }) => void) => cb({ add: (value) => { tool = value; } }),
          list: async () => [{ id: A4_TOOL_NAME }],
        },
        permission: { assert: async () => { if (deny) throw new Error("permission denied"); } },
      });
      const invoke = () => tool!.execute({ operation: "promote" }, {
        id: "call", messageID: "message", sessionID: "session", agent: A4_AGENT_ID,
        signal: new AbortController().signal,
      });
      await expect(invoke()).rejects.toThrow("permission denied");
      expect(calls).toBe(0);
      await gateway.close();
      gateway = undefined;
      deny = false;
      await expect(invoke()).rejects.toThrow("A4_GATEWAY_UNAVAILABLE");
      expect(calls).toBe(0);
    } finally {
      await gateway?.close();
      await rm(root, { recursive: true, force: true });
    }
  });
});
