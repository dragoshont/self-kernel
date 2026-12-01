import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { candidateFunction, checkApplication, type WorkflowMilestone } from "../../../scripts/experiment-b4-check.js";

const milestone: WorkflowMilestone = {
  id: "trim-title",
  signature: "trimTitle(value: string): string",
  requirement: "trim the input",
  checks: [{ args: ["  task  "], result: "task" }, { args: ["   "], error: "RangeError" }],
};

it("keeps independent checks distinct from a well-formed generated answer", async () => {
  const dir = await realpath(await mkdtemp(join(tmpdir(), "workflow-live-checks-")));
  try {
    const correct = candidateFunction("export function trimTitle(value: string) { const result = value.trim(); if (!result) throw new RangeError(); return result; }", milestone);
    const wrong = candidateFunction("export function trimTitle(value: string) { return value; }", milestone);
    expect(correct).not.toBeNull();
    expect(wrong).not.toBeNull();
    expect(await checkApplication(dir, correct!, [milestone])).toEqual({ passed: 2, total: 2, status: "passed" });
    expect(await checkApplication(dir, wrong!, [milestone])).toEqual({ passed: 0, total: 2, status: "failed" });
    expect(candidateFunction(`export const extra = 1;\n${correct}`, milestone)).toBeNull();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
