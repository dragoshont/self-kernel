/**
 * C09-15 — Adapter data edges (§9 conformance table, row 15: "Errors, optional
 * values, large inputs and cancellation preserve their documented meaning").
 *
 * These tests drive the real kernel and the real bounded Pi adapter through
 * `kernel.executeTool` / `kernel.host.invoke`. Nothing about kernel behaviour is
 * mocked; only foreign Pi hooks are customised via the adapter's documented
 * `activate` option. Deviations from the ideal spec are asserted honestly and
 * called out in comments.
 */
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { ToolPolicyRequest } from "@self/contracts";
import { CancelledError, type Kernel } from "@self/kernel";
import {
  createPiAdapter,
  PI_ADAPTER_MANIFEST,
  type PiAdapterOptions,
} from "@self/module-pi-adapter";
import { createTestKernel } from "./helpers.js";

const ADAPTER_ID = PI_ADAPTER_MANIFEST.id;
const TEST_PI_REVISION = "pi-conformance-fixture@edge-cases";

function createTestPiAdapter(options: PiAdapterOptions) {
  return createPiAdapter({
    ...options,
    pinnedRevision: TEST_PI_REVISION,
    artifactDigest: `sha256:${"0".repeat(64)}`,
  });
}

function eventsOfType(kernel: Kernel, runId: string, type: string) {
  return kernel.events(runId).filter((event) => event.type === type);
}

function deniedReason(kernel: Kernel, runId: string): string {
  const denied = eventsOfType(kernel, runId, "tool.denied");
  expect(denied).toHaveLength(1);
  return String(denied[0]!.data["reason"]);
}

function toolRequest(runId: string, actionId: string): ToolPolicyRequest {
  return {
    kind: "tool",
    runId,
    action: {
      actionId,
      kind: "shell",
      payload: { command: "echo hello" },
    },
    worker: { kernelId: "worker-1", identity: "worker", roles: ["worker"] },
    context: {},
  };
}

describe("C09-15 adapter data edges", () => {
  it("C09-02 pinned fixture bytes match the manifest artifact digest", async () => {
    const source = await readFile(
      fileURLToPath(
        new URL(
          "../../modules/pi-adapter/src/pinned/pi-extension.ts",
          import.meta.url,
        ),
      ),
    );
    const digest = createHash("sha256").update(source).digest("hex");
    expect(PI_ADAPTER_MANIFEST.provenance.artifactDigest).toBe(`sha256:${digest}`);
  });

  it("C09-02 replacement foreign source must declare a pinned revision", () => {
    expect(() =>
      createPiAdapter({ activate: () => undefined }),
    ).toThrow(/pinnedRevision/);
  });

  it("C09-15 optional value absent — an absent optional field stays absent and the effect runs once", async () => {
    const seen: Array<Record<string, unknown>> = [];
    const adapter = createTestPiAdapter({
      activate: (pi) => {
        pi.on("tool:before", (raw) => {
          const event = raw as { tool: string; input: Record<string, unknown> };
          seen.push(event.input);
          return undefined; // "no opinion", not a denial
        });
      },
    });
    const { kernel, runId } = await createTestKernel({ modules: [adapter] });
    const action = {
      actionId: "edge-optional-1",
      kind: "shell" as const,
      payload: { command: "echo hello" }, // optional "cwd" is absent
    };

    const outcome = await kernel.executeTool({ runId, action });
    expect(outcome.status).toBe("succeeded");
    expect(outcome.detail).toBe("recorded by kernel (no executor configured)");

    // The hook observed the payload unchanged: the optional key is not
    // materialised as `undefined` and not dropped/restated either.
    expect(seen).toHaveLength(1);
    const input = seen[0]!;
    expect(Object.prototype.hasOwnProperty.call(input, "cwd")).toBe(false);
    expect(input["cwd"]).toBeUndefined();
    expect(input["command"]).toBe("echo hello");

    const effects = eventsOfType(kernel, runId, "tool.effect");
    expect(effects).toHaveLength(1);
    expect(effects[0]!.data).toMatchObject({
      actionId: "edge-optional-1",
      status: "succeeded",
    });

    // Replay returns the recorded outcome BEFORE policy runs: still one hook
    // call and one effect.
    const replay = await kernel.executeTool({ runId, action });
    expect(replay.alreadyApplied).toBe(true);
    expect(seen).toHaveLength(1);
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(1);
    await kernel.close();
  });

  it("C09-15 optional value absent — pinned fixture allows a payload missing the optional command field", async () => {
    const { kernel, runId } = await createTestKernel({
      modules: [createPiAdapter()],
    });
    // The pinned tool:before hook reads an optional `command` from shell
    // payloads; here `kind: "write"` never carries one.
    const outcome = await kernel.executeTool({
      runId,
      action: { actionId: "edge-optional-2", kind: "write", payload: { path: "src/a.ts" } },
    });
    expect(outcome.status).toBe("succeeded");
    expect(eventsOfType(kernel, runId, "tool.denied")).toHaveLength(0);
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(1);
    await kernel.close();
  });

  it("C09-15 tool:after is observational, runs once after the effect, and cannot veto or replay it", async () => {
    const seen: string[] = [];
    const logs: string[] = [];
    const { kernel, runId } = await createTestKernel({
      modules: [
        createTestPiAdapter({
          onLog: (message) => logs.push(message),
          activate: (pi) => {
            pi.on("tool:after", async (raw) => {
              const event = raw as { outcome: { status: string } };
              seen.push(event.outcome.status);
              throw new Error("telemetry hook failed");
            });
          },
        }),
      ],
    });
    const action = {
      actionId: "edge-after-1",
      kind: "write" as const,
      payload: { path: "src/a.ts" },
    };
    const first = await kernel.executeTool({ runId, action });
    const replay = await kernel.executeTool({ runId, action });
    expect(first.status).toBe("succeeded");
    expect(replay.alreadyApplied).toBe(true);
    expect(seen).toEqual(["succeeded"]);
    expect(logs).toContain("Pi tool:after handler threw; observation dropped");
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(1);
    await kernel.close();
  });

  it("C09-15 large input — payload above the adapter byte limit is denied before the effect and before the hook", async () => {
    let hookCalls = 0;
    const { kernel, runId } = await createTestKernel({
      modules: [
        createTestPiAdapter({
          maxActionBytes: 128,
          activate: (pi) => {
            pi.on("tool:before", () => {
              hookCalls += 1;
              return { block: false };
            });
          },
        }),
      ],
    });
    const outcome = await kernel.executeTool({
      runId,
      action: {
        actionId: "edge-large-1",
        kind: "shell",
        payload: { command: "x".repeat(500) },
      },
    });
    expect(outcome.status).toBe("denied");
    expect(outcome.detail).toContain("E_BUDGET_EXCEEDED");
    // Deny happened before both the foreign hook and the protected effect:
    // the size check in the adapter precedes the handler loop, and the kernel
    // records no effect for a denial.
    expect(hookCalls).toBe(0);
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    expect(kernel.store.getTransition(`tool:${runId}:edge-large-1`)).toBeUndefined();
    expect(deniedReason(kernel, runId)).toBe(
      `policy_failure:${ADAPTER_ID}:E_BUDGET_EXCEEDED`,
    );
    await kernel.close();
  });

  it("C09-15 hook throws (sync) — denied, effect never occurs, error code visible in kernel events", async () => {
    let hookCalls = 0;
    const { kernel, runId } = await createTestKernel({
      modules: [
        createTestPiAdapter({
          activate: (pi) => {
            pi.on("tool:before", () => {
              hookCalls += 1;
              throw new Error("sync boom");
            });
          },
        }),
      ],
    });
    const outcome = await kernel.executeTool({
      runId,
      action: { actionId: "edge-sync-throw-1", kind: "shell", payload: { command: "echo hi" } },
    });
    expect(outcome.status).toBe("denied");
    expect(hookCalls).toBe(1);
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    expect(deniedReason(kernel, runId)).toBe(
      `policy_failure:${ADAPTER_ID}:E_PROTOCOL`,
    );
    await kernel.close();
  });

  it("C09-15 hook throws (async reject) — rejected hooks fail closed before the effect", async () => {
    const { kernel, runId } = await createTestKernel({
      modules: [
        createTestPiAdapter({
          activate: (pi) => {
            pi.on("tool:before", async () => {
              throw new Error("async boom");
            });
          },
        }),
      ],
    });
    const outcome = await kernel.executeTool({
      runId,
      action: { actionId: "edge-async-throw-1", kind: "shell", payload: { command: "echo hi" } },
    });
    expect(outcome.status).toBe("denied");
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    expect(deniedReason(kernel, runId)).toBe(
      `policy_failure:${ADAPTER_ID}:E_PROTOCOL`,
    );
    await kernel.close();
  });

  it("C09-15 malformed hook result — a non-object or boolean result is denied with no effect", async () => {
    const { kernel, runId } = await createTestKernel({
      modules: [
        createTestPiAdapter({
          activate: (pi) => {
            pi.on("tool:before", (raw) => {
              const event = raw as { input: Record<string, unknown> };
              if (event.input["mode"] === "string") return "block me please";
              if (event.input["mode"] === "boolean") return true;
              return undefined;
            });
          },
        }),
      ],
    });
    for (const [actionId, mode] of [
      ["edge-malformed-string", "string"],
      ["edge-malformed-boolean", "boolean"],
    ] as const) {
      const outcome = await kernel.executeTool({
        runId,
        action: {
          actionId,
          kind: "shell",
          payload: { command: "echo hi", mode },
        },
      });
      expect(outcome.status).toBe("denied");
    }
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    const denied = eventsOfType(kernel, runId, "tool.denied");
    expect(denied).toHaveLength(2);
    for (const event of denied) {
      expect(String(event.data["reason"])).toBe(
        `policy_failure:${ADAPTER_ID}:E_INVALID_RESULT`,
      );
    }
    await kernel.close();
  });

  it("C09-15 malformed hook result — unknown object keys fail closed", async () => {
    const { kernel, runId } = await createTestKernel({
      modules: [
        createTestPiAdapter({
          activate: (pi) => {
            // A handler meant to veto but with a typo'd key (`deny`, not
            // `block`). The adapter validates only the `block` key's type and
            // ignores unknown keys.
            pi.on("tool:before", () => ({ deny: true, reason: "oops" }));
          },
        }),
      ],
    });
    const outcome = await kernel.executeTool({
      runId,
      action: { actionId: "edge-malformed-unknown", kind: "shell", payload: { command: "echo hi" } },
    });
    expect(outcome.status).toBe("denied");
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    expect(deniedReason(kernel, runId)).toBe(
      `policy_failure:${ADAPTER_ID}:E_INVALID_RESULT`,
    );
    await kernel.close();
  });

  // Signal cancellation is exposed by both `executeTool` and `host.invoke`.
  // Host rejection handlers are attached before a pre-aborted signal is
  // observed, so late module rejection cannot become an unhandled rejection.

  it("C09-15 cancellation — a pre-aborted signal cancels host invoke before any hook runs and records no effect", async () => {
    let hookCalls = 0;
    const { kernel, runId } = await createTestKernel({
      modules: [
        createTestPiAdapter({
          activate: (pi) => {
            pi.on("tool:before", () => {
              hookCalls += 1;
              return { block: false };
            });
          },
        }),
      ],
    });
    await expect(
      kernel.host.invoke(ADAPTER_ID, "policy.evaluate.v1", toolRequest(runId, "edge-cancel-1"), {
        runId,
        signal: AbortSignal.abort(new Error("user cancelled")),
      }),
    ).rejects.toMatchObject({ name: "CancelledError", code: "E_CANCELLED" });
    expect(hookCalls).toBe(0);
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    await kernel.close();
  });

  it("C09-15 cancellation — an abort during hook evaluation stops later hooks and surfaces E_CANCELLED", async () => {
    const controller = new AbortController();
    let laterHookCalls = 0;
    const adapter = createTestPiAdapter({
      activate: (pi) => {
        // First hook cancels mid-evaluation; the adapter re-checks
        // CallContext.signal before each remaining handler.
        pi.on("tool:before", () => {
          controller.abort(new CancelledError("deadline exceeded"));
          return undefined;
        });
        pi.on("tool:before", () => {
          laterHookCalls += 1;
          return { block: false };
        });
      },
    });
    const { kernel, runId } = await createTestKernel({ modules: [adapter] });
    await expect(
      kernel.host.invoke(ADAPTER_ID, "policy.evaluate.v1", toolRequest(runId, "edge-cancel-2"), {
        runId,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ name: "CancelledError", code: "E_CANCELLED" });
    expect(laterHookCalls).toBe(0);
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    await kernel.close();
  });

  it("C09-15 cancellation — executeTool on a cancelled run is denied with no orphan effect", async () => {
    const { kernel, runId } = await createTestKernel({
      modules: [createPiAdapter()],
    });
    kernel.cancelRun(runId, "edge cancellation");
    await expect(
      kernel.executeTool({
        runId,
        action: { actionId: "edge-cancel-3", kind: "shell", payload: { command: "echo hi" } },
      }),
    ).rejects.toMatchObject({ code: "E_DENIED" });
    expect(eventsOfType(kernel, runId, "tool.effect")).toHaveLength(0);
    await kernel.close();
  });
});
