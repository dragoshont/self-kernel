/** Derived analysis of saved artifacts/samples; never rerun model/host trials. */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { evidenceRoot, record, sources, hash } from "../common.ts";
import { gradeCandidate } from "../applications/grade.ts";
import { firstPartyRuntimeFingerprint } from "../applications/runtime-provenance.ts";

const appsBytes = await readFile(join(evidenceRoot, "same-core-applications-02.json"));
const apps = JSON.parse(appsBytes.toString("utf8"));
const coding = apps.applications.find((a: any) => a.name === "coding");
assert.equal(hash(coding.candidateSource), coding.effects.find((e: any) => e.kind === "candidate-write").sha256);
const grade = gradeCandidate(coding.candidateSource);
assert.deepEqual(grade.actual, coding.checks.actual);
const invalidCandidates = [
  "export function sumSquares(values: number[]): number { return String(values.reduce((a,b)=>a+b*b,0)) as unknown as number; }",
  "export function sumSquares(values: any[]): any { return values.reduce((a,b)=>a+b*b,0); }",
];
const counterexamples = invalidCandidates.map(source => {
  let rejected = false;
  try { gradeCandidate(source); } catch { rejected = true; }
  assert(rejected);
  return { sourceSha256: hash(source), rejected };
});
const runtimeBytes = await readFile(join(evidenceRoot, "reuse-runtime-01.json"));
const runtime = JSON.parse(runtimeBytes.toString("utf8"));
const samples = runtime.outcomes[0];
const stats = (values: number[]) => {
  assert(values.length > 0 && values.every(Number.isFinite));
  const sorted = [...values].sort((a, b) => a - b), middle = Math.floor(values.length / 2);
  return { n: values.length, min: sorted[0], median: values.length % 2 ? sorted[middle] : (sorted[middle - 1]! + sorted[middle]!) / 2,
    max: sorted.at(-1), mean: values.reduce((sum, value) => sum + value, 0) / values.length };
};
const corrected = Object.fromEntries(["direct", "contract"].map(arm => {
  assert.equal(samples.warm.samplesMs[arm].length, 20);
  const cold = samples.cold.filter((s: any) => s.arm === arm).map((s: any) => s.invocationMs);
  assert.equal(cold.length, 5);
  return [arm, { warm: stats(samples.warm.samplesMs[arm]), coldInvocation: stats(cold),
    oldWarmMedian: samples.warm.stats[arm].median }];
}));
await record("artifact-regrade-and-statistics-01.json", { classification: "append-only-derived-analysis-not-new-scored-trial", result: "PASS",
  recordedAt: new Date().toISOString(), inputs: { "same-core-applications-02.json": hash(appsBytes), "reuse-runtime-01.json": hash(runtimeBytes) },
  source: await sources(["experiments/phase2/audit/regrade-and-statistics.ts", "experiments/phase2/applications/grade.ts",
    "experiments/phase2/applications/runtime-provenance.ts", "experiments/phase2/common.ts"]),
  retainedCandidate: { sourceSha256: hash(coding.candidateSource), writeHashMatches: true, grade }, rejectedCounterexamples: counterexamples,
  applicationProvenance: { originalEntryHashUnchanged: apps.provenance.sameCore,
    originalSourceInputsUnchanged: apps.provenance.sourceUnchanged, originalCompiledClosureBeforeDispatch: "NOT_RECORDED",
    currentPostHocFirstPartyRuntime: await firstPartyRuntimeFingerprint(),
    limitation: "post-hoc closure hash is not retroactive dispatch-time attestation; H3 remains scoped/partial" },
  correctedRuntimeStatistics: corrected,
  interpretation: "Even-count medians corrected from retained samples; no new timings, causal/significance or whole-host-latency claim",
  realInferenceCalls: 0, hostExecutions: 0 });
