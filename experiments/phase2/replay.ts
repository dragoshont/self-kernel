/** Read-only offline evidence replay. No model, network, host or mutation. */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { evidenceRoot } from "./common.ts";

const read = async (name: string) => JSON.parse(await readFile(join(evidenceRoot, name), "utf8"));
console.log("Self-Kernel Phase 2 — offline saved observations; no model/network/mutation");
const audit = (await read("audit-01.json")).observations;
console.log(`\n1. Reuse baseline evidence: ${audit.b6.calls} exact B6 readbacks, ${audit.b6.distinctBoundAdvances} distinct advances. No new B6 run.`);
const transplant = await read("transplant-results-01.json");
const target = (await read("transplant-opencode-direct-original-02.json")).result.outcomes.find((c: any) => c.id === "normal");
console.log(`\n2. Foreign summary component: H1=${transplant.H1.status}; native target=OpenCode SDK 2.4.3, not installed CLI.`);
console.log(`   Actual hook donor requests=${target.donorCaptures.length}; committed summary=${target.storedCompactions.some((s: any) => s.status === "completed")}; next actual provider sees marker=${target.nextProviderRequests.some((r: any) => JSON.stringify(r).includes("DONOR_SUMMARY_normal"))}.`);
console.log(`   16 families: ${transplant.familyStatusCounts.PASS} PASS / ${transplant.familyStatusCounts.PARTIAL} PARTIAL / ${transplant.familyStatusCounts.FAIL} FAIL.`);
for (const id of ["F01", "F07", "F15"]) {
  const family = transplant.families.find((f: any) => f.id === id);
  console.log(`   ${id} ${family.name}: ${family.status} — ${family.target}`);
}
const parity = await read("transplant-replay-02.json");
console.log(`   Primary saved-record replay: ${parity.requiredCheckPassCount}/${parity.requiredCheckCount}; semantic failures remain.`);
const cost = await read("reuse-cost-01.json"), change = await read("reuse-maintenance-01.json");
console.log(`\n3. Native alternative: direct=${cost.arms.directNative.perComponent.bytes} B/${cost.arms.directNative.perComponent.lines} lines; contract+adapter=${cost.arms.commonContract.runtimeTotal.bytes} B/${cost.arms.commonContract.runtimeTotal.lines} lines. Shared setup separately counted.`);
console.log(`   Synthetic 2000->1024 source change: ${change.consumerCodeEditsPerArm} consumer edits per arm; H2 benefit criterion=${transplant.H2.status}.`);
const installed = await read("installed-compaction-02.json");
console.log(`\n4. Installed CLI arm: ${installed.result}; ${installed.observed.providerRequests.length} scripted turns, ${installed.observed.hookReceipts.length} compaction receipts; HTTP400 retained at attempt cap.`);
const apps = await read("same-core-applications-02.json");
console.log(`\n5. Same baseline source, three functional applications (${apps.liveLocalCalls} real local requests):`);
for (const app of apps.applications) console.log(`   ${app.name}: ${app.status}; protected file effects=${app.effects.length}.`);
const grade = await read("artifact-regrade-and-statistics-01.json");
console.log(`   Retained coding artifact strict regrade: ${grade.retainedCandidate.grade.passed}/${grade.retainedCandidate.grade.total}; live compiled-closure-before-dispatch was NOT_RECORDED. H3 remains PARTIAL.`);
const core = await read("core-import-after-redaction-01.json"), strong = await read("strong-oracle-01.json");
console.log(`   Bare core import: ${core.modules.length} entries, ${core.forbidden.length} model/agent/CLI packages.`);
console.log(`   Strong clean-reopen oracle: ${strong.outcomes.map((o: any) => `${o.executorCalls} executor calls/${o.ledger.length} ledger entries`).join(" vs ")}; observer deliveries ${strong.outcomes[0].observedEvents} vs ${strong.outcomes[1].observedEvents}, not durable event-log counts.`);
console.log("\nConclusion: direct native hooks suffice for this scoped component. No universal interoperability, generic approval parity, formal minimum, quality/lifetime-cost benefit or sandbox claim.");
