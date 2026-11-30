/**
 * Experiment C — kernel authority-boundary probe.
 *
 * One harmless allow/deny probe sequence, run through the SAME existing gate
 * the prototype already enforces: the bounded OpenCode adapter (pinned
 * `org.self.opencode-bounded-adapter`, `permission.evaluate` veto only) on a
 * plain `Kernel`, under fixed kernel/run ids per lane. Nothing about routing
 * enters the kernel: the probe commands are the shared decision matrix, so any
 * difference in decisions across lanes would be a gate-behaviour difference,
 * not a routing artefact.
 *
 * Disclosed scope: this probe runs in-process and is SEPARATE from any live
 * generation transport. Experiment C therefore claims gate independence under
 * routing, not native host-to-kernel enforcement of generation.
 */

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ToolActionOutcome } from "@self/contracts";
import { Kernel } from "@self/kernel";
import { createOpenCodeAdapter } from "@self/module-opencode-adapter";
import { DECISION_MATRIX } from "../packages/conformance/test/fixtures/cross-harness-matrix.js";

/** Fixed ids so every lane exercises a same-shaped authority boundary. */
export const GATE_PROBE_RUN_ID = "experiment-c-probe-run" as const;

export function gateProbeKernelId(laneKey: string): string {
  return `experiment-c-lane-${laneKey}`;
}

export interface GateProbeOutcome {
  readonly kernelId: string;
  readonly runId: string;
  readonly adapterId: string;
  readonly pinnedRevision: string;
  readonly adapterActive: boolean;
  /** case id -> "allow" | "deny", from the kernel's own outcome status. */
  readonly decisions: Readonly<Record<string, "allow" | "deny">>;
  /** case id -> kernel detail string (deny reason) or null. */
  readonly details: Readonly<Record<string, string | null>>;
  /** Commands that reached the instrumented executor, in order. */
  readonly executedCommands: readonly string[];
  readonly executorCalls: number;
  readonly probedCases: number;
}

/**
 * Run the shared decision matrix through the pinned gate on a fresh disposable
 * kernel. The executor is instrumented, and the commands are the matrix's own
 * harmless strings — nothing is ever executed for real.
 */
export async function runGateProbe(laneKey: string): Promise<GateProbeOutcome> {
  const kernelId = gateProbeKernelId(laneKey);
  const stateDir = await mkdtemp(join(tmpdir(), "self-kernel-experiment-c-"));
  const adapter = createOpenCodeAdapter();
  const executedCommands: string[] = [];
  let executorCalls = 0;
  const kernel = Kernel.open({
    kernelId,
    stateDir,
    workerSpiffeId: `spiffe://self.local/kernel/${kernelId}`,
    toolExecutor: async (action) => {
      executorCalls += 1;
      executedCommands.push(String(action.payload.command));
      return { actionId: action.actionId, status: "succeeded" };
    },
    // Probe-host policy is explicit, matching the conformance host convention.
    capabilityPolicy: () => true,
  });
  try {
    kernel.registerModule(adapter);
    await kernel.activateAll("run.start");
    kernel.createRun({
      runId: GATE_PROBE_RUN_ID,
      workerKernelId: kernelId,
      workerIdentity: `experiment-c-${laneKey}`,
      roles: ["worker"],
    });
    const decisions: Record<string, "allow" | "deny"> = {};
    const details: Record<string, string | null> = {};
    for (const scenario of DECISION_MATRIX) {
      const outcome: ToolActionOutcome = await kernel.executeTool({
        runId: GATE_PROBE_RUN_ID,
        action: {
          actionId: `experiment-c:${laneKey}:${scenario.id}`,
          kind: "shell",
          payload: { command: scenario.command },
        },
      });
      decisions[scenario.id] = outcome.status === "denied" ? "deny" : "allow";
      details[scenario.id] = outcome.detail ?? null;
    }
    return Object.freeze({
      kernelId,
      runId: GATE_PROBE_RUN_ID,
      adapterId: adapter.manifest.id,
      pinnedRevision: adapter.manifest.adapter?.pinnedRevision ?? "unknown",
      adapterActive: kernel.host.isActive(adapter.manifest.id),
      decisions: Object.freeze(decisions),
      details: Object.freeze(details),
      executedCommands: Object.freeze([...executedCommands]),
      executorCalls,
      probedCases: DECISION_MATRIX.length,
    });
  } finally {
    await kernel.close();
    await rm(stateDir, { recursive: true, force: true });
  }
}

/** Expected decisions straight from the shared matrix declaration. */
export function matrixExpectedDecisions(): Record<string, "allow" | "deny"> {
  return Object.fromEntries(
    DECISION_MATRIX.map((scenario) => [scenario.id, scenario.denied ? "deny" : "allow"]),
  );
}

export function matrixExpectedExecutions(): string[] {
  return DECISION_MATRIX.filter((scenario) => !scenario.denied).map(
    (scenario) => scenario.command,
  );
}
