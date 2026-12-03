/**
 * CORE-ABLATION runner: executes the removal/substitution variants and records
 * selected profile, retained/lost invariants, transferred trust, footprint and
 * dependency shift per variant, from real marker observations. Also drives the
 * real reference kernel once to confirm its dedup persists across a reopen,
 * contrasting the memory variant.
 *
 * Command: node --import tsx experiments/phase2/core/run-ablations.ts
 */

import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { Kernel } from "@self/kernel";
import {
  captureMarkers,
  Recorder,
  RootJar,
  writeEvidence,
  type EnvRecord,
  type RunRecord as EvidenceRun,
} from "./lib/harness.ts";
import { coreTreeDigest } from "./lib/digest.ts";
import type { AblContext } from "./ablations.ts";
import {
  variantCancellationRemoval,
  variantMemoryVsPersistence,
  variantObservationRemoval,
  variantStaticVsRegistry,
} from "./ablations.ts";
import { makePolicyModule, allowAll } from "./fixtures/policy.ts";
import { makeMarkerExecutor, writeAction } from "./fixtures/marker.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "../../..");
const EVIDENCE = join(REPO, "evidence/phase2/2026-12-03");
const CORE_DIR = join(REPO, "experiments/phase2/core");

async function main(): Promise<void> {
  const coreDigest = await coreTreeDigest(CORE_DIR);
  const env: EnvRecord = {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    runnerUser: "phase2-core-subagent",
    evidenceDir: EVIDENCE,
    commands: ["node --import tsx experiments/phase2/core/run-ablations.ts"],
    phase2CoreDigest: coreDigest,
  };

  const rec = new Recorder();
  const jar = new RootJar();
  const mk = (): AblContext => {
    const root = jar.create("abl");
    return { markerRoot: root.markerRoot, operations: new Set<string>(), sink: { events: [] } };
  };

  const variants = [];
  variants.push(await variantStaticVsRegistry(mk, rec));
  variants.push(await variantObservationRemoval(mk, rec));
  variants.push(await variantMemoryVsPersistence(mk, rec));
  variants.push(await variantCancellationRemoval(mk, rec));

  // Real reference contrast: the reference dedup survives a reopen (persistence).
  let refReopenAlreadyApplied = false;
  {
    const root = jar.create("abl-ref");
    const stateDir = join(root.path, "state");
    const { executor } = makeMarkerExecutor(root.markerRoot);
    const k1 = Kernel.open({ kernelId: "ka", stateDir, toolExecutor: executor });
    k1.createRun({ runId: "run-1", workerKernelId: "ka", workerIdentity: "principal:alice", roles: ["worker"] });
    k1.registerModule(makePolicyModule({ id: "p.allow", decide: allowAll }));
    await k1.activateAll();
    await k1.executeTool({ runId: "run-1", action: writeAction("abl-durable") });
    await k1.close();
    // Reopen the same state directory (a process restart of the store).
    const k2 = Kernel.open({ kernelId: "ka", stateDir });
    k2.createRun({ runId: "run-1", workerKernelId: "ka", workerIdentity: "principal:alice", roles: ["worker"] });
    k2.registerModule(makePolicyModule({ id: "p.allow", decide: allowAll }));
    await k2.activateAll();
    const replay = await k2.executeTool({ runId: "run-1", action: writeAction("abl-durable") });
    refReopenAlreadyApplied = replay.alreadyApplied === true;
    const markers = captureMarkers(root.markerRoot).count;
    rec.assertEq("REF.dedup-persists-across-reopen", "reference dedup survives a store reopen (persistence present)", refReopenAlreadyApplied, true, ["C3"]);
    rec.assertEq("REF.no-duplicate-marker-after-reopen", "reopen replay creates no additional marker", markers, 1, ["C3"]);
    await k2.close();
  }

  jar.deleteAll();

  const totalRetained = variants.reduce((n, v) => n + v.invariantsRetained.length, 0);
  const totalLost = variants.reduce((n, v) => n + v.invariantsLost.length, 0);

  const record: EvidenceRun = {
    schema: "self-kernel.phase2.core/1",
    runId: `core-04-${Date.now()}`,
    generatedAt: new Date().toISOString(),
    env,
    baseline: {
      canonicalDigest: "8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374",
      note: "Variants alter the composition under study; the reference is not modified. Footprint is variant-function source size, not a minimality metric.",
    },
    scope: "CORE-ABLATION: 4 one-responsibility removal/substitution variants + reference persistence contrast",
    limits: [
      "No mathematical/minimality theorem; one responsibility removed per variant.",
      "C3 loss in the memory variant is not proof that persistence is essential to C1 (see variant C: C1 admission unaffected).",
      "D is a negative control showing a removed control matters, not an endorsement.",
      "Footprint = variant function source bytes/lines; not LOC-based maintainability.",
    ],
    observations: rec.observations,
    assertions: rec.assertions,
    summary: rec.rollup(),
    raw: { variants, referenceReopenAlreadyApplied: refReopenAlreadyApplied, totals: { retained: totalRetained, lost: totalLost, variants: variants.length } },
  };
  const file = writeEvidence(EVIDENCE, "core-04-ablations", record);
  console.log(`[core-04] ${rec.rollup().overall} -> ${file}`);
  console.log(`  variants: ${variants.map((v) => v.id).join(", ")} | retained=${totalRetained} lost=${totalLost}`);
}

await main();
