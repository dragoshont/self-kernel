import { rm } from "node:fs/promises";
import {
  createOpenCodeAdapter,
  createOpenCodePluginAdapter,
  OPENCODE_ADAPTER_MANIFEST,
} from "@self/module-opencode-adapter";
import type { ToolActionRequest } from "@self/contracts";
import type { KernelModule } from "@self/kernel";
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
 * C09-21 — Cross-harness portability: one policy, expressed for two hosts,
 * yields identical kernel decisions. The Pi and OpenCode gates are different
 * native plugin forms; the kernel must not disagree about allow/deny between
 * them for any case in the shared matrix.
 */
it("C09-21 the same policy enforced through Pi and OpenCode adapters reaches identical decisions", async () => {
  const { createHeadlessPiAdapter } = await import("@self/module-pi-adapter");
  const provenance = {
    pinnedRevision: "pi@cross-harness",
    artifactDigest: `sha256:${"1".repeat(64)}`,
    license: "MIT",
  };

  // The SAME policy as the OpenCode gate, written in Pi's native tool_call form.
  // Two independent host plugins, one rule; portability is measured by the
  // kernel reaching identical decisions across them.
  type PiNativeApi = {
    on(event: string, handler: (event: { toolName: string; input: Record<string, unknown> }) => unknown): void;
  };
  const piGate = (pi: PiNativeApi) => {
    pi.on("tool_call", (event) => {
      if (event.toolName !== "bash") return undefined;
      const command = String(event.input["command"] ?? "");
      if (/(^|\s)rm\s+-rf(\s|$)/.test(command)) {
        return { block: true, reason: "Dangerous command blocked" };
      }
      return undefined;
    });
  };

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

  const piAdapter = createHeadlessPiAdapter({
    activate: piGate,
    ...provenance,
  });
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
        // Deliberately reach outside the supported hook name via an untyped view.
        await (ctx.permission as unknown as Record<string, unknown>)["hook"](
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
