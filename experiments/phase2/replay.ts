/** Read-only offline evidence replay. No model, network, host or mutation. */
import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { evidenceRoot } from "./common.ts";

console.log("Self-Kernel Phase 2 — saved local observations, not a live experiment");
for (const name of (await readdir(evidenceRoot)).filter(n => n.endsWith(".json")).sort()) {
  const report = JSON.parse(await readFile(join(evidenceRoot, name), "utf8"));
  const status = report.result ?? report.status ?? report.classification ?? "UNCLASSIFIED";
  console.log(`${name}: ${status}`);
  if (name === "audit-01.json") {
    const audit = report.observations;
    console.log(`  Retained B6 audit: ${audit.b6.calls} exact readbacks; ${audit.b6.distinctBoundAdvances} bound advances; no rerun.`);
    console.log(`  Pi compaction import: ${audit["pi-compaction"].resolvedModuleCount} modules, ${audit["pi-compaction"].packages.length} packages; UI loaded=${audit["pi-compaction"].loadsCodingAgentUI}.`);
  }
  if (name.startsWith("installed-compaction")) {
    console.log(`  Installed target: ${report.observed.providerRequests.length} scripted provider calls, ${report.observed.hookReceipts.length} compaction receipts.`);
    if (report.failure) console.log(`  Blocker: ${String(report.failure).split("\n")[0].replace(/--server\s+\S+/u, "--server <loopback>")}`);
  }
  if (name.startsWith("same-core-applications")) for (const app of report.applications) {
    console.log(`  ${app.name}: ${app.status}; provider requests=${app.providerRequests.length}; fixture effects=${app.effects.length}.`);
  }
}
console.log("Interpretation: named profiles only; direct-native adoption may be simpler. No quality, lifetime-cost, universal interoperability or sandbox claim.");
