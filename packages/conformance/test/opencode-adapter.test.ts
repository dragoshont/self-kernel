import { rm } from "node:fs/promises";
import {
  createOpenCodeAdapter,
  createOpenCodePluginAdapter,
  OPENCODE_ADAPTER_MANIFEST,
} from "@self/module-opencode-adapter";
import type { MilestonePolicyRequest, ToolActionRequest } from "@self/contracts";
import type { CallContext, Kernel, KernelModule } from "@self/kernel";
import { expect, it } from "vitest";
import { DECISION_MATRIX } from "./fixtures/cross-harness-matrix.js";
import { createTestKernel } from "./helpers.js";

/**
 * C09-20 — The bounded OpenCode adapter enforces the pinned permission-gate
 * veto across the shared decision matrix, and never lets a denied action reach
 * the protected executor.
 */
it("C09-20 OpenCode adapter enforces the pinned permission-gate veto over the decision matrix", async () => {
  const executed: string[] = [];
  const adapter = createOpenCodeAdapter();
  const { kernel, runId, dir } = await createTestKernel({
    modules: [adapter],
    toolExecutor: async (action) => {
      executed.push(String(action.payload.command));
      return { actionId: action.actionId, status: "succeeded" };
    },
  });
  try {
    expect(kernel.host.isActive(adapter.manifest.id)).toBe(true);
    const expectedExecuted: string[] = [];
    for (const scenario of DECISION_MATRIX) {
      const outcome = await kernel.executeTool({
        runId,
        action: { actionId: scenario.id, kind: "shell", payload: { command: scenario.command } },
      });
      expect(outcome.status, scenario.id).toBe(scenario.denied ? "denied" : "succeeded");
      if (scenario.denied) {
        expect(outcome.detail, scenario.id).toBe("Dangerous command blocked");
      } else {
        expectedExecuted.push(scenario.command);
      }
    }
    // Only the allowed actions ever touched the protected effect.
    expect(executed).toEqual(expectedExecuted);
  } finally {
    await kernel.close();
    await rm(dir, { recursive: true, force: true });
  }
});

/**
 * C09-21 — Cross-harness portability: one policy, enforced through the two
 * pinned native host fixtures, yields identical kernel decisions. The Pi and
 * OpenCode gates are different native plugin forms; the kernel must not
 * disagree about allow/deny between them for any case in the shared matrix.
 * Both adapters run their real pinned sources with real provenance — the Pi
 * fixture's additional `.git` write rule is outside this shell-only matrix.
 */
it("C09-21 the same policy enforced through Pi and OpenCode adapters reaches identical decisions", async () => {
  const { createPiAdapter } = await import("@self/module-pi-adapter");

  const decisionsFor = async (
    adapter: KernelModule,
  ): Promise<Record<string, "allow" | "deny">> => {
    const { kernel, runId, dir } = await createTestKernel({
      modules: [adapter],
      toolExecutor: async (action) => ({ actionId: action.actionId, status: "succeeded" }),
    });
    const decisions: Record<string, "allow" | "deny"> = {};
    try {
      for (const scenario of DECISION_MATRIX) {
        const outcome = await kernel.executeTool({
          runId,
          action: { actionId: scenario.id, kind: "shell", payload: { command: scenario.command } },
        });
        decisions[scenario.id] = outcome.status === "denied" ? "deny" : "allow";
      }
    } finally {
      await kernel.close();
      await rm(dir, { recursive: true, force: true });
    }
    return decisions;
  };

  const piAdapter = createPiAdapter();
  const openCodeAdapter = createOpenCodeAdapter();

  const [pi, openCode] = await Promise.all([
    decisionsFor(piAdapter),
    decisionsFor(openCodeAdapter),
  ]);

  expect(openCode).toEqual(pi);
  // And both match the matrix's declared expectations, so parity is not a
  // degenerate "everything denies / everything allows" agreement.
  const expected = Object.fromEntries(
    DECISION_MATRIX.map((c) => [c.id, c.denied ? "deny" : "allow"]),
  );
  expect(openCode).toEqual(expected);
});

/**
 * C09-22 — The bounded adapter rejects unsupported OpenCode surface instead of
 * downgrading it: any non-`evaluate` permission hook or any access to another
 * plugin context domain fails activation, and the resulting inactive
 * authorization provider denies (fail-closed).
 */
it("C09-22 OpenCode adapter rejects unsupported surface and fails closed", async () => {
  const provenance = {
    pinnedRevision: "test-only",
    artifactDigest: `sha256:${"0".repeat(64)}`,
    license: "Apache-2.0",
  };
  const action: ToolActionRequest = {
    actionId: "call",
    kind: "shell",
    payload: { command: "echo unchanged" },
  };

  // (a) A non-evaluate permission hook is unsupported.
  const badHook = createOpenCodePluginAdapter(
    {
      id: "self.bad-hook",
      async setup(ctx) {
        // Exercise the runtime guard a JavaScript caller would reach.
        const unchecked = ctx.permission as unknown as { hook(name: string, handler: () => void): Promise<void> };
        await unchecked.hook(
          "pre_tool_use",
          () => undefined,
        );
      },
    },
    provenance,
  );
  const failedHook = await createTestKernel({ modules: [badHook] });
  try {
    expect(failedHook.kernel.host.isActive(badHook.manifest.id)).toBe(false);
    expect(failedHook.kernel.events(failedHook.runId)).toContainEqual(
      expect.objectContaining({
        type: "extension.failed",
        data: expect.objectContaining({ code: "E_UNSUPPORTED_SEMANTICS" }),
      }),
    );
    const result = await failedHook.kernel.executeTool({ runId: failedHook.runId, action });
    expect(result.status).toBe("denied");
  } finally {
    await failedHook.kernel.close();
    await rm(failedHook.dir, { recursive: true, force: true });
  }

  // (b) Access to an unsupported context domain (e.g. `tool`) is rejected.
  const badDomain = createOpenCodePluginAdapter(
    {
      id: "self.bad-domain",
      async setup(ctx) {
        void (ctx as unknown as Record<string, unknown>)["tool"];
      },
    },
    provenance,
  );
  const failedDomain = await createTestKernel({ modules: [badDomain] });
  try {
    expect(failedDomain.kernel.host.isActive(badDomain.manifest.id)).toBe(false);
    const result = await failedDomain.kernel.executeTool({ runId: failedDomain.runId, action });
    expect(result.status).toBe("denied");
  } finally {
    await failedDomain.kernel.close();
    await rm(failedDomain.dir, { recursive: true, force: true });
  }

  // (c) An interactive `ask` outcome has no kernel representation and must fail
  // closed rather than be silently treated as allow.
  const askGate = createOpenCodePluginAdapter(
    {
      id: "self.ask-gate",
      async setup(ctx) {
        await ctx.permission.hook("evaluate", (event) => {
          event.effect = "ask";
        });
      },
    },
    provenance,
  );
  const askKernel = await createTestKernel({
    modules: [askGate],
    toolExecutor: async (a) => ({ actionId: a.actionId, status: "succeeded" }),
  });
  try {
    expect(askKernel.kernel.host.isActive(askGate.manifest.id)).toBe(true);
    const result = await askKernel.kernel.executeTool({ runId: askKernel.runId, action });
    expect(result.status).toBe("denied");
    expect(result.detail).toContain("E_UNSUPPORTED_SEMANTICS");
    expect(askKernel.kernel.events(askKernel.runId).filter((e) => e.type === "tool.effect"))
      .toHaveLength(0);
  } finally {
    await askKernel.kernel.close();
    await rm(askKernel.dir, { recursive: true, force: true });
  }

  expect(OPENCODE_ADAPTER_MANIFEST.provides).toEqual(["policy.evaluate.v1"]);
  expect(OPENCODE_ADAPTER_MANIFEST.failure).toEqual({
    crash: "deny",
    decisionTimeout: "deny",
    protocolError: "deny",
  });
});

/**
 * C09-24 — The bounded adapter fails closed OUTSIDE the five-case fixture:
 * malformed/unknown request subjects, malformed tool inputs, undeclared tool
 * kinds, invalid hook effects/messages, unsupported permission-API lookups,
 * multiple/late hook registrations and cancellation must all refuse WITHOUT
 * the instrumented executor ever running and without a native gate call on
 * malformed input. `kind: "milestone"` is the single disclosed pass-through
 * subject; no unknown subject is ever allowed by default.
 */
it("C09-24 the bounded OpenCode adapter fails closed on malformed, undeclared and late input", async () => {
  const provenance = {
    pinnedRevision: "test-only",
    artifactDigest: `sha256:${"0".repeat(64)}`,
    license: "Apache-2.0",
  };
  const validShellAction = (actionId: string): ToolActionRequest => ({
    actionId,
    kind: "shell",
    payload: { command: "echo self-kernel" },
  });
  const toolRequest = (runId: string, action: unknown): Record<string, unknown> => ({
    kind: "tool",
    runId,
    action,
    worker: { kernelId: "worker-1", identity: "worker", roles: ["worker"] },
    context: {},
  });
  const milestoneRequest = (runId: string): MilestonePolicyRequest => ({
    kind: "milestone",
    runId,
    milestoneId: "implement",
    attempt: 1,
    snapshot: {
      digest: "2".repeat(64),
      runId,
      milestoneId: "implement",
      files: [],
      createdAt: "2026-01-01T00:00:00.000Z",
    },
    worker: { kernelId: "worker-1", identity: "worker", roles: ["worker"] },
    context: {},
  });
  const directCall = (signal: AbortSignal): CallContext => ({
    extensionId: OPENCODE_ADAPTER_MANIFEST.id,
    requestId: "c09-24-direct",
    traceId: "c09-24-direct",
    deadlineMs: Date.now() + 60_000,
    signal,
  });

  // Every scenario runs against a kernel whose instrumented executor must
  // stay empty and whose durable effects must stay zero.
  const withKernel = async (
    adapter: KernelModule,
    body: (kernel: Kernel, runId: string, executed: string[]) => Promise<void>,
  ): Promise<void> => {
    const executed: string[] = [];
    const { kernel, runId, dir } = await createTestKernel({
      modules: [adapter],
      toolExecutor: async (action) => {
        executed.push(action.actionId);
        return { actionId: action.actionId, status: "succeeded" };
      },
    });
    try {
      await body(kernel, runId, executed);
      expect(executed, "protected executor must never run").toEqual([]);
      expect(
        kernel.events(runId).filter((e) => e.type === "tool.effect"),
        "no durable effect may be recorded",
      ).toHaveLength(0);
    } finally {
      await kernel.close();
      await rm(dir, { recursive: true, force: true });
    }
  };

  // (a) Malformed requests and unknown subjects fail closed; milestone is the
  // only explicit pass-through.
  const adapter = createOpenCodeAdapter();
  await withKernel(adapter, async (kernel, runId) => {
    const invoke = (payload: unknown): Promise<unknown> =>
      kernel.host.invoke(adapter.manifest.id, "policy.evaluate.v1", payload, { runId });

    await expect(invoke(null)).rejects.toMatchObject({ code: "E_PROTOCOL" });
    await expect(invoke("evaluate this")).rejects.toMatchObject({ code: "E_PROTOCOL" });
    await expect(invoke({ runId, action: validShellAction("no-kind") })).rejects.toMatchObject({
      code: "E_PROTOCOL",
    });
    await expect(invoke({ kind: 7, runId })).rejects.toMatchObject({ code: "E_PROTOCOL" });

    for (const kind of ["permission", "review", "tool.v2"]) {
      await expect(invoke({ kind, runId })).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    }

    await expect(invoke(milestoneRequest(runId))).resolves.toMatchObject({ kind: "allow" });
    await expect(invoke({ kind: "milestone", runId })).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    for (const corrupt of [
      (() => { const r = milestoneRequest(runId); return { ...r, snapshot: { ...r.snapshot, digest: "sha256:" + "2".repeat(64) } }; })(),
      (() => { const r = milestoneRequest(runId); return { ...r, snapshot: { ...r.snapshot, runId: "other-run" } }; })(),
      (() => { const r = milestoneRequest(runId); return { ...r, snapshot: { ...r.snapshot, milestoneId: "other-milestone" } }; })(),
      (() => { const r = milestoneRequest(runId); return { ...r, attempt: 0 }; })(),
    ]) {
      await expect(invoke(corrupt)).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    }

    await expect(invoke({ kind: "tool", runId })).rejects.toMatchObject({
      code: "E_INVALID_RESULT",
    });
    for (const bad of [
      { actionId: "shell-no-cmd", kind: "shell", payload: {} },
      { actionId: "shell-num-cmd", kind: "shell", payload: { command: 42 } },
      { actionId: "shell-empty-cmd", kind: "shell", payload: { command: "" } },
      { actionId: "write-no-path", kind: "write", payload: { contents: "x" } },
      { actionId: "conflicting-path", kind: "read", payload: { path: "first", file: "second" } },
    ]) {
      await expect(invoke(toolRequest(runId, bad))).rejects.toMatchObject({
        code: "E_INVALID_RESULT",
      });
    }
    for (const kind of ["delete", "toString"]) {
      await expect(
        invoke(toolRequest(runId, { actionId: "undeclared", kind, payload: { path: "x" } })),
      ).rejects.toMatchObject({ code: "E_UNSUPPORTED_SEMANTICS" });
    }
  });

  // (a2) The byte budget covers the whole action. Write contents never appear
  // in the projected resources, so budgeting only the projection would let an
  // oversized body through.
  const smallBudget = createOpenCodePluginAdapter(
    {
      id: "self.small-budget",
      async setup(ctx) {
        await ctx.permission.hook("evaluate", () => undefined);
      },
    },
    provenance,
    { maxActionBytes: 128 },
  );
  await withKernel(smallBudget, async (kernel, runId) => {
    await expect(
      kernel.host.invoke(
        smallBudget.manifest.id,
        "policy.evaluate.v1",
        toolRequest(runId, {
          actionId: "oversized-write",
          kind: "write",
          payload: { path: "out.txt", contents: "x".repeat(1024) },
        }),
        { runId },
      ),
    ).rejects.toMatchObject({ code: "E_BUDGET_EXCEEDED" });
  });

  // (b) An effect outside the pinned allow/ask/deny set never reaches the
  // executor as an allow.
  const invalidEffect = createOpenCodePluginAdapter(
    {
      id: "self.invalid-effect",
      async setup(ctx) {
        await ctx.permission.hook("evaluate", (event) => {
          if (event.resources[0] === "echo bad-message") {
            (event as unknown as { message: unknown }).message = 42;
            return;
          }
          (event as unknown as { effect: unknown }).effect = "sometimes";
        });
      },
    },
    provenance,
  );
  await withKernel(invalidEffect, async (kernel, runId) => {
    expect(kernel.host.isActive(invalidEffect.manifest.id)).toBe(true);
    const result = await kernel.executeTool({ runId, action: validShellAction("bad-effect") });
    expect(result.status).toBe("denied");
    expect(result.detail).toContain("E_PROTOCOL");
    const badMessageResult = await kernel.executeTool({
      runId,
      action: { actionId: "bad-allow-message", kind: "shell", payload: { command: "echo bad-message" } },
    });
    expect(badMessageResult.status).toBe("denied");
    expect(badMessageResult.detail).toContain("E_PROTOCOL");
  });

  // (c) A non-string deny message is never surfaced as the decision reason.
  const badMessage = createOpenCodePluginAdapter(
    {
      id: "self.bad-message",
      async setup(ctx) {
        await ctx.permission.hook("evaluate", (event) => {
          event.effect = "deny";
          (event as unknown as { message: unknown }).message = { note: "not a string" };
        });
      },
    },
    provenance,
  );
  await withKernel(badMessage, async (kernel, runId) => {
    const decision = await kernel.host.invoke(
      badMessage.manifest.id,
      "policy.evaluate.v1",
      toolRequest(runId, validShellAction("bad-message")),
      { runId },
    );
    expect(decision).toEqual({
      kind: "deny",
      reason: "blocked by pinned OpenCode plugin",
      code: "opencode_veto",
    });
  });

  // (d) Multiple evaluate registrations have no verified native ordering: the
  // adapter rejects them and activation fails even if the plugin swallows it.
  const duplicateHooks = createOpenCodePluginAdapter(
    {
      id: "self.duplicate-hooks",
      async setup(ctx) {
        await ctx.permission.hook("evaluate", () => undefined);
        try {
          await ctx.permission.hook("evaluate", () => undefined);
        } catch {
          // swallowed: the adapter's activation-time disclosure must still fail closed
        }
      },
    },
    provenance,
  );
  await withKernel(duplicateHooks, async (kernel, runId) => {
    expect(kernel.host.isActive(duplicateHooks.manifest.id)).toBe(false);
    expect(kernel.events(runId)).toContainEqual(
      expect.objectContaining({
        type: "extension.failed",
        data: expect.objectContaining({ code: "E_UNSUPPORTED_SEMANTICS" }),
      }),
    );
    const result = await kernel.executeTool({ runId, action: validShellAction("dup-1") });
    expect(result.status).toBe("denied");
  });

  // (e) An unsupported lookup inside the permission API (e.g. `ask`) is
  // rejected, so activation fails closed.
  const badLookup = createOpenCodePluginAdapter(
    {
      id: "self.bad-permission-lookup",
      async setup(ctx) {
        void (ctx.permission as unknown as Record<string, unknown>)["ask"];
      },
    },
    provenance,
  );
  await withKernel(badLookup, async (kernel, runId) => {
    expect(kernel.host.isActive(badLookup.manifest.id)).toBe(false);
    const result = await kernel.executeTool({ runId, action: validShellAction("lookup-1") });
    expect(result.status).toBe("denied");
  });

  // (f) Hook registration is frozen after activation: late registration from
  // a captured context is refused, and a re-entrant registration from inside
  // a handler fails the evaluation closed.
  let lateHook: ((name: string, handler: () => void) => Promise<unknown>) | undefined;
  const lateGate = createOpenCodePluginAdapter(
    {
      id: "self.late-registration",
      async setup(ctx) {
        const permission = ctx.permission;
        lateHook = (name, handler) =>
          Promise.resolve(
            (permission as unknown as { hook(n: string, h: unknown): unknown }).hook(name, handler),
          );
        await ctx.permission.hook("evaluate", async () => {
          await lateHook!("evaluate", () => undefined);
        });
      },
    },
    provenance,
  );
  await withKernel(lateGate, async (kernel, runId) => {
    expect(kernel.host.isActive(lateGate.manifest.id)).toBe(true);
    await expect(lateHook!("evaluate", () => undefined)).rejects.toMatchObject({
      code: "E_UNSUPPORTED_SEMANTICS",
    });
    const result = await kernel.executeTool({ runId, action: validShellAction("late-1") });
    expect(result.status).toBe("denied");
    expect(result.detail).toContain("E_UNSUPPORTED_SEMANTICS");
  });

  // (g) Cancellation is checked before AND after the handler await: a
  // pre-aborted signal never reaches the gate, and an abort landing during
  // evaluation refuses the seeded allow instead of returning it.
  let hookCalls = 0;
  const controller = new AbortController();
  const cancelGate = createOpenCodePluginAdapter(
    {
      id: "self.cancel-probe",
      async setup(ctx) {
        await ctx.permission.hook("evaluate", () => {
          hookCalls += 1;
          controller.abort(new Error("deadline exceeded"));
        });
      },
    },
    provenance,
  );
  await withKernel(cancelGate, async (kernel, runId) => {
    await expect(
      cancelGate.handle(
        "policy.evaluate.v1",
        toolRequest(runId, validShellAction("cancel-1")),
        directCall(AbortSignal.abort(new Error("user cancelled"))),
      ),
    ).rejects.toMatchObject({ code: "E_CANCELLED" });
    expect(hookCalls).toBe(0);

    await expect(
      cancelGate.handle(
        "policy.evaluate.v1",
        toolRequest(runId, validShellAction("cancel-2")),
        directCall(controller.signal),
      ),
    ).rejects.toMatchObject({ code: "E_CANCELLED" });
    expect(hookCalls).toBe(1);
  });
});
