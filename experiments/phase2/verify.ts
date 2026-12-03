/** Publication-integrity validation, NOT a blanket scientific conformance pass. */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFile, readdir, access } from "node:fs/promises";
import { join, resolve } from "node:path";
import { sourceDigest } from "../../scripts/source-digest.ts";
import { scanDirectory, scanWorkingTree } from "../../scripts/publication-privacy.ts";
import { root, evidenceRoot, baselineDigest, hash, jsonHash, sources, record } from "./common.ts";
import { retainedInstalledAttempt01, retainedInstalledAttempt02 } from "./installed/retained-source.ts";
import { gradeCandidate } from "./applications/grade.ts";

const exec = promisify(execFile);
const research = resolve(root, "../self-kernel-research-phase2");
const read = async (name: string) => JSON.parse(await readFile(join(evidenceRoot, name), "utf8"));
const checks: Array<{ name: string; pass: boolean; detail?: unknown }> = [];
const check = async (name: string, fn: () => unknown | Promise<unknown>) => {
  try { const detail = await fn(); checks.push({ name, pass: true, ...(detail === undefined ? {} : { detail }) }); }
  catch (error) { checks.push({ name, pass: false, detail: error instanceof Error ? error.message : String(error) }); }
};
await check("unchanged-baseline-source", async () => assert.equal(await sourceDigest(root), baselineDigest));
await check("published-main-checkouts-untouched", async () => {
  for (const [directory, head] of [["self-kernel", "4f2e40aebf4d5b7a3b1d32da96f8c662acef49b6"],
    ["self-kernel-research", "2e10a5c27abe2810a86dded928bc15c757b9b7bf"]]) {
    const cwd = resolve(root, "..", directory!);
    assert.equal((await exec("git", ["rev-parse", "HEAD"], { cwd })).stdout.trim(), head);
    assert.equal((await exec("git", ["status", "--porcelain"], { cwd })).stdout.trim(), "");
  }
});
await check("new-evidence-json-readable", async () => {
  const names = (await readdir(evidenceRoot)).filter(n => n.endsWith(".json"));
  for (const name of names) await read(name);
  return { files: names.length };
});
await check("transplant-scored-source-snapshot", async () => {
  const r = await read("transplant-results-01.json");
  for (const [path, expected] of Object.entries(r.source)) {
    let bytes = await readFile(join(root, path));
    if (hash(bytes) !== expected) bytes = (await exec("git", ["show", `b92793e:${path}`], { cwd: root, encoding: "buffer" })).stdout;
    assert.equal(hash(bytes), expected, path);
  }
  assert.equal(jsonHash(Object.fromEntries(Object.entries(r.source).sort())), r.phase2SourceDigest);
  for (const [path, expected] of Object.entries(r.upstream)) assert.equal(hash(await readFile(join(root, path))), expected);
  assert.deepEqual(r.familyStatusCounts, { FAIL: 1, PASS: 7, PARTIAL: 8 });
  assert.deepEqual(r.canonicalOriginalCaseStatusCounts, { PASS: 44, FAIL: 8 });
  return { sourceFiles: Object.keys(r.source).length, historicalCommit: "b92793e", result: r.H1.status };
});
await check("primary-replay-input-bindings-and-retained-failures", async () => {
  const r = await read("transplant-replay-02.json");
  for (const [path, expected] of Object.entries(r.inputs)) assert.equal(hash(await readFile(join(evidenceRoot, path))), expected);
  assert.equal(r.requiredCheckCount, 66); assert.equal(r.requiredCheckPassCount, 64);
  return { passed: 64, total: 66, meaning: "two semantic failures retained, not an all-pass suite" };
});
await check("direct-contract-source-surface", async () => {
  const r = await read("reuse-cost-01.json");
  assert.equal((await readFile(join(root, "experiments/phase2/transplant/direct.ts"))).length, 565);
  assert.equal((await readFile(join(root, "experiments/phase2/transplant/contract.ts"))).length +
    (await readFile(join(root, "experiments/phase2/transplant/contract-adapter.ts"))).length, 1551);
  assert.equal(r.arms.directNative.perComponent.bytes, 565);
  assert.equal(r.arms.commonContract.runtimeTotal.bytes, 1551);
  const maintenance = await read("reuse-maintenance-01.json");
  assert.equal(maintenance.consumerCodeEditsPerArm, 0);
  return { interpretation: "no measured contract maintenance advantage" };
});
await check("strict-retained-local-artifact", async () => {
  const r = await read("same-core-applications-02.json");
  assert.equal(r.liveLocalCalls, 3);
  assert(r.applications.every((a: any) => a.status === "PASS"));
  const coding = r.applications.find((a: any) => a.name === "coding");
  assert.equal(hash(coding.candidateSource), coding.effects.find((e: any) => e.kind === "candidate-write").sha256);
  const grade = gradeCandidate(coding.candidateSource);
  assert.equal(grade.passed, 8);
  assert(r.applications.flatMap((a: any) => a.providerRequests).every((p: any) => p.modelExact && p.responseModel === "Qwen3.8-Flash-Next-oQ5e-WLSRefit-MTP"));
  return { artifactTests: 8, originalLiveClosureAttestation: "partial; do not retroattest" };
});
await check("installed-original-source-reconstruction", async () => {
  const first = await read("installed-compaction-01.json"), second = await read("installed-compaction-02.json");
  assert.equal(hash(await retainedInstalledAttempt01()), first.source["experiments/phase2/installed/run.ts"]);
  assert.equal(hash(await retainedInstalledAttempt02()), second.source["experiments/phase2/installed/run.ts"]);
  assert.equal(first.result, "BLOCKED"); assert.equal(second.result, "BLOCKED");
});
await check("core-redaction-lineage-and-adjudication", async () => {
  const r = await read("core-sanitization-01.json");
  assert.equal(r.transformations.length, 9);
  for (const entry of r.transformations) {
    assert.equal(hash(await readFile(join(evidenceRoot, entry.file))), entry.publicationSha256);
    assert.equal(entry.scientificValuesUnchanged, true);
  }
  const review = await read("core-review-adjudication-01.json");
  assert.equal(review.H3.status, "PARTIAL"); assert.equal(review.H4.status, "PARTIAL");
  assert.equal(review.H5.status, "PARTIAL");
  assert(review.records.filter((r: any) => r.recorderValidity === "INVALID_OR_INCOMPLETE").length >= 2);
});
await check("strong-new-reference-effect-oracle", async () => {
  const r = await read("strong-oracle-01.json"); assert.equal(r.result, "PASS");
  assert.equal(r.runtimeBefore.digest, r.runtimeAfter.digest);
  assert.equal(Object.keys(r.runtimeBefore.files).length, 24);
  for (const item of r.outcomes) { assert.equal(item.executorCalls, 2); assert.equal(item.ledger.length, 2); }
  assert.deepEqual(r.outcomes[0].ledger, r.outcomes[1].ledger);
  assert(r.outcomes[0].observedEvents > 0 && r.outcomes[1].observedEvents === 0);
});
await check("phase2-global-no-emit-typecheck", async () => {
  await exec(process.execPath, ["node_modules/typescript/bin/tsc", "-p", "experiments/phase2/tsconfig.json"], { cwd: root, timeout: 120000 });
});
await check("required-research-deliverables", async () => {
  for (const file of ["PHASE2_EXPERIMENT_PROTOCOL.md", "HARNESS_CAPABILITY_MATRIX.md", "FOREIGN_COMPONENT_TRANSPLANT.md",
    "REUSE_COST_COMPARISON.md", "KERNEL_MINIMALITY.md", "EXISTING_RUNTIME_BASELINE.md", "PHASE2_EXPERIMENT_RESULTS.md",
    "CLAIM_TO_EVIDENCE.md", "PRESENTATION_EVIDENCE_PACK.md", "PAPER_EVIDENCE_HANDOFF.md", "PHASE2_HANDOVER.md"]) await access(join(research, file));
});
for (const [path, label, directory] of [[join(root, "experiments/phase2"), "phase2-source", true],
  [evidenceRoot, "phase2-evidence", true], [research, "phase2-research", false]] as const) {
  await check(`privacy-${label}`, async () => {
    const r = directory ? await scanDirectory(path, label) : await scanWorkingTree(path);
    assert.deepEqual(r.findings, []); return { scanned: r.scanned, skipped: r.skipped };
  });
}
const result = checks.every(check => check.pass) ? "PASS" : "FAIL";
await record(process.argv[2] ?? "publication-validation-01.json", { classification: "publication-integrity-not-scientific-conformance", result,
  recordedAt: new Date().toISOString(), checks, scientificHypotheses: { H1: "PARTIAL", H2: "FAIL", H3: "PARTIAL", H4: "PARTIAL", H5: "PARTIAL" },
  source: await sources(["experiments/phase2/verify.ts", "experiments/phase2/common.ts"]),
  realInferenceCalls: 0, hostExecutions: 0 });
if (result !== "PASS") process.exitCode = 1;
