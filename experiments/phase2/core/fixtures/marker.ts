/**
 * Real, harmless marker effect executed only after the kernel authorises a tool
 * action. Writing the marker file is the mediated effect the runner observes
 * independently on disk. `status: "succeeded"` is reported back to the kernel.
 */

import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ToolActionOutcome, ToolActionRequest } from "@self/contracts";
import type { RunRecord, ToolExecutionContext } from "@self/kernel";

export interface ExecutorStats {
  invocations: number;
  written: string[];
}

export function makeMarkerExecutor(
  markerRoot: string,
  stats: ExecutorStats = { invocations: 0, written: [] },
): {
  executor: (
    action: ToolActionRequest,
    run: RunRecord,
    context: ToolExecutionContext,
  ) => Promise<ToolActionOutcome>;
  stats: ExecutorStats;
} {
  const executor = async (
    action: ToolActionRequest,
    run: RunRecord,
    _context: ToolExecutionContext,
  ): Promise<ToolActionOutcome> => {
    stats.invocations += 1;
    if (action.kind !== "write") {
      return {
        actionId: action.actionId,
        status: "failed",
        detail: `core marker executor only handles write, got ${action.kind}`,
      };
    }
    const content = `marker:${action.actionId}:run=${run.runId}`;
    const path = join(markerRoot, `${action.actionId}.marker`);
    writeFileSync(path, content, "utf8");
    stats.written.push(action.actionId);
    return {
      actionId: action.actionId,
      status: "succeeded",
      detail: `marker written: ${action.actionId}`,
    };
  };
  return { executor, stats };
}

export function writeAction(
  actionId: string,
  payload: Record<string, unknown> = {},
): ToolActionRequest {
  return { actionId, kind: "write", payload };
}
