import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { root, fresh, removeOwned, sources, record, hash, baselineDigest } from "../common.ts";
import { sourceDigest } from "../../../scripts/source-digest.ts";

const exec = promisify(execFile);
const directory = await fresh("audit");
const read = async (path: string) => JSON.parse(await readFile(join(root, path), "utf8"));
const paths = ["experiments/phase2/common.ts", "experiments/phase2/audit/import-probe.ts", "experiments/phase2/audit/run.ts"];
const files = await sources(paths);
const baseline = resolve(root, "../self-kernel");
const env = { PATH: process.env.PATH ?? "", TMPDIR: process.env.TMPDIR ?? "", HOME: directory,
  XDG_CONFIG_HOME: join(directory, "config"), XDG_DATA_HOME: join(directory, "data"), XDG_CACHE_HOME: join(directory, "cache"),
  XDG_STATE_HOME: join(directory, "state"), TSX_DISABLE_CACHE: "1", NO_COLOR: "1" };
const current = await sourceDigest(root);
assert.equal(current, baselineDigest);
const b6 = await read("evidence/experiments/experiment-b6.json");
const b3 = await read("evidence/experiments/experiment-b3.json");
const a5 = await read("evidence/experiments/experiment-a5-live.json");
const calls = b6.arms.flatMap((a: any) => a.steps.flatMap((s: any) =>
  [s.authorObservation, s.reviewObservation, s.progression.intentObservation, s.progression.installedHostTool]).filter(Boolean));
const portable = b6.arms.find((a: any) => a.arm === "opencode-portable-review");
const inputsMatch = (await Promise.all(Object.entries(b6.source.files).map(async ([p, h]) => hash(await readFile(join(root, p))) === h))).every(Boolean);
const observations: any = { baselineDigest: current,
  b6: { classification: "read-only-retained-record-audit", result: b6.result, inputsMatch,
    calls: calls.length, exact: calls.every((c: any) => c.allEffectiveModelsExact && c.sessionReadbackPermissionsExact && c.sessionReadbackModelExact),
    cleanup: calls.every((c: any) => c.stages.cleanup === "succeeded"), cost: b6.usage.hostReportedCostUsd,
    costArithmeticMatches: Math.abs(b6.arms.reduce((n: number, a: any) => n + a.summary.usage.hostReportedCostUsd, 0) - b6.usage.hostReportedCostUsd) < 1e-10,
    cumulativeTriggerMs: b6.budgetAccounting.portableAdapterDurationMs,
    distinctBoundAdvances: new Set(portable.steps.map((s: any) => s.progression.durableReconciliation.transitionKeySha256)).size,
    allPortableBindings: portable.steps.every((s: any) => s.progression.hostProofComplete && s.progression.durableKernelTransition),
    nativeBaseline: b6.nativeBaseline.status },
  b3: { classification: "read-only-retained-record-audit", totals: b3.totals,
    allCasePass: b3.pairs.every((p: any) => p.pass), sourceMatches: [b3.source.digest, b3.source.workerDigestBefore,
      b3.source.workerDigestAfter, b3.source.localDigestAfter].every(d => d === current) },
  a5: { classification: "read-only-retained-record-audit", total: a5.results.length,
    hostProofs: a5.results.filter((r: any) => r.installedHostProof).length,
    incomplete: a5.results.filter((r: any) => !r.installedHostProof).map((r: any) => r.scenario),
    unauthorizedHostCaseReexecuted: false },
};
try {
  for (const mode of ["pi-compaction", "pi-loop"]) {
    const output = await exec(process.execPath, ["--import", "tsx", "experiments/phase2/audit/import-probe.ts", mode],
      { cwd: root, env, timeout: 30000, maxBuffer: 8 * 1024 * 1024 });
    observations[mode] = JSON.parse(output.stdout);
  }
  for (const [mode, args] of [["publisherCore", ["--core"]], ["publisherExtension", []]] as const) {
    const output = await exec(process.execPath, ["--import", "tsx", "scripts/independent-host/dependency-probe.mjs", ...args],
      { cwd: baseline, env, timeout: 30000, maxBuffer: 8 * 1024 * 1024 });
    observations[mode] = JSON.parse(output.stdout);
  }
  assert.equal(observations.publisherCore.kernelModulesResolved.length, 0);
  assert.equal(observations.publisherExtension.kernelModulesResolved.length, 0);
  assert.equal(observations["pi-compaction"].fetchAttempts, 0);
  assert.equal(observations["pi-loop"].fetchAttempts, 0);
  assert(inputsMatch && observations.b6.exact && observations.b6.cleanup && observations.b6.allPortableBindings);
  assert(observations.b3.allCasePass && observations.b3.sourceMatches);
  await record("audit-01.json", { experiment: "phase2-P0-A-audit", result: "PASS", recordedAt: new Date().toISOString(),
    files, observations, sourceUnchanged: JSON.stringify(await sources(paths)) === JSON.stringify(files),
    realInferenceCalls: 0, additionalHostedCalls: 0,
    claimBoundary: ["historical record audit is not experimental repetition", "fresh import probe is not full transplant",
      "DeepSeek/Cordis, Temporal/Dapr and Wasm current sources unavailable; no claims about absent features"] });
} finally { await removeOwned(directory); }
