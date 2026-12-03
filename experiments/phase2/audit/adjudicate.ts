/** Append-only claim adjudication from retained records and independent review. */
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { evidenceRoot, record, sources, hash } from "../common.ts";

const names = (await readdir(evidenceRoot)).filter(n => /^core-0[1-5]-.*\.run\d+\.json$/u.test(n)).sort();
const records: any[] = [];
for (const name of names) {
  const bytes = await readFile(join(evidenceRoot, name));
  const value = JSON.parse(bytes.toString("utf8"));
  const invalidAssertions = value.assertions.map((a: any, index: number) => ({ a, index }))
    .filter(({ a }: any) => !a || typeof a !== "object" || typeof a.status !== "string")
    .map(({ index }: any) => index);
  records.push({ name, sha256: hash(bytes), recordedSummary: value.summary, invalidAssertions,
    recorderValidity: invalidAssertions.length ? "INVALID_OR_INCOMPLETE" : "STRUCTURALLY_VALID",
    statusInterpretation: invalidAssertions.length ? "Recorded PASS rollup is not an additional passing replication" : "subject to explicit scope adjudication" });
}
const redaction = JSON.parse(await readFile(join(evidenceRoot, "core-sanitization-01.json"), "utf8"));
for (const item of redaction.transformations) {
  assert.equal(hash(await readFile(join(evidenceRoot, item.file))), item.publicationSha256);
  assert.equal(item.scientificValuesUnchanged, true);
}
const canonical = ["core-01-reference-executor.run2.json", "core-02-reference-gate.run2.json",
  "core-03-direct-call-comparator.run2.json", "core-04-ablations.run2.json", "core-05-import-probe.run1.json"];
const fixes = [
  { id: "R-ABLATION-D", severity: "high", source: "core/ablations.ts", status: "CLAIM_NARROWED",
    adjudication: "D removes cancellation and replay jointly, not one responsibility. Returned statuses/two unique marker files do not independently count duplicate effects. FULL_FLAGS without ledgerPath is not a valid intact durable replay control. Do not count D among isolated ablations." },
  { id: "R-APPROVAL", severity: "high", source: "core/comparator.ts; core/run-comparator.ts", status: "CLAIM_NARROWED",
    adjudication: "Action-ID approval allowlist is PARTIAL/different fixture, not snapshot/attempt/principal/expiry/revocation-bound reference authority. Changed-input freshness/rebinding NOT_RUN." },
  { id: "R-PROVENANCE", severity: "medium", status: "CLAIM_NARROWED_AND_FUTURE_RECORDER_FIXED",
    adjudication: "Core runner baseline digest was declared, not recomputed there; parent audit/strong-oracle separately rehashed it. Application02 proves unchanged entry hash/source inputs, not dispatch-time complete compiled closure. Full first-party JS fingerprint now recorded only as post-hoc/current or in new deterministic controls; do not retroattest live calls." },
  { id: "R-EFFECT-ORACLE", severity: "medium", status: "OLD_CLAIM_NARROWED_NEW_CONTROL_ADDED",
    adjudication: "Old fixed filenames/reopen-without-executor do not independently prove non-reexecution. strong-oracle-01 uses actual append-only effects and the same working executor before/after clean reopen, with observer configured/omitted. Clean reopen is not injected process failure." },
  { id: "R-GRADER", severity: "medium", status: "FIXED_AND_RETAINED_ARTIFACT_REGRADED",
    adjudication: "Future grader requires exact exported TS signature, strict typecheck, eight finite numeric results and independent values. Retained candidate passes; numeric-string/wrong-signature controls rejected. No model rerun." },
  { id: "R-IMPORT-REPRODUCTION", severity: "medium", status: "ORIGINAL_SCOPE_NARROWED_NEW_PROBE_REPRODUCIBLE",
    adjudication: "Original core05 is an aggregate from a one-off launcher, not a fully retained raw resolver log. A committed run-import-probe.ts now writes full relocated module list/child summary with scrubbed env and no model/CLI/provider dependencies." },
  { id: "R-MEDIAN", severity: "low", status: "DERIVED_ANALYSIS_CORRECTED",
    adjudication: "Even-count medians now average the middle pair. Original raw timing record unchanged; derived corrected sample statistics require no timing rerun and imply no significance." },
  { id: "R-REPLAY-SCOPE", severity: "medium", status: "CLAIM_NARROWED",
    adjudication: "Primary transplant replay regrades saved observations. Supplemental/maintenance status tables include copied summaries; do not call those copied tables an independent full semantic replay." },
];
await record("core-review-adjudication-01.json", { classification: "append-only-adversarial-review-adjudication", result: "PARTIAL",
  recordedAt: new Date().toISOString(), records, canonicalScientificRecords: canonical,
  privacy: { rawOriginalsRetainedPrivately: true, publicTransformationLedger: "core-sanitization-01.json", outcomesUnchanged: true },
  findings: fixes,
  H3: { status: "PARTIAL", modelFreeReferenceImport: "PASS scoped to fresh resolution probe", functionalCompositions: "PASS deterministic/chat/coding",
    strictLiveCompiledClosureAttestation: "NOT_RECORDED before dispatch", modelProviderMediation: "application-direct/outside core tool API",
    callerAuthentication: "NOT_SUPPORTED by executeTool facade; trusted run creator remains in TCB", baselineRequiresSQLite: true },
  H4: { status: "PARTIAL", toyCompositionSubstitutions: ["static binding", "observation removal", "memory versus configured persistent ledger"],
    jointControlExcludedFromIsolatedCount: "D", actualReferenceSubstitution: "observation sink configured/omitted with strong executor oracle",
    unproved: ["global minimum", "general C1 deny parity for original C memory predicate", "C3 process-failure recovery", "removal of reference kernel registry/storage internals"] },
  H5: { status: "PARTIAL", supported: "Actual native summary hooks/direct import need no Self-Kernel runtime for that scope",
    limits: ["direct-call governed comparator is narrower than reference snapshot/review authority", "Temporal/Dapr/Wasm/DeepSeek current sources unavailable; not disproved"] },
  followups: ["privacy-regression-01.json", "core-import-after-redaction-01.json", "strong-oracle-01.json", "artifact-regrade-and-statistics-01.json"],
  reviewer: { context: "separate non-implementer GitHub Copilot-backed general subagent", effectiveModelReadback: "not exposed",
    usage: "not exposed", externalCertification: false },
  source: await sources(["experiments/phase2/audit/adjudicate.ts", "experiments/phase2/common.ts"]),
  noModelOrScoredHostRunRepeatedForThisAdjudication: true });
