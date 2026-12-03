/**
 * CORE-EXEC / CORE-GATE reference runner.
 *
 * Drives deterministic, governed work through the public `Kernel` facade with no
 * model, provider credentials, CLI or inference. Effects are real marker files
 * written by a kernel-supplied executor; the runner counts them on disk and reads
 * back committed SQLite state as independent observations.
 *
 * Command: node --import tsx experiments/phase2/core/run-core-reference.ts
 */

import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { Kernel, type KernelOptions } from "@self/kernel";
import type { KernelError as KernelErrorType } from "@self/contracts";
import {
  codeOf,
  captureMarkers,
  messageOf,
  readMarker,
  Recorder,
  RootJar,
  writeEvidence,
  type EnvRecord,
  type RunRecord as EvidenceRun,
} from "./lib/harness.ts";
import { coreTreeDigest } from "./lib/digest.ts";
import {
  allowAll,
  deferOnTool,
  deferOnMilestone,
  denyAll,
  makePolicyModule,
  principalGated,
} from "./fixtures/policy.ts";
import { makeMarkerExecutor, writeAction } from "./fixtures/marker.ts";
import { buildSignedReview, makeStubReviewPort } from "./fixtures/review.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "../../..");
const EVIDENCE = join(REPO, "evidence/phase2/2026-12-03");
const CORE_DIR = join(REPO, "experiments/phase2/core");

const COMMANDS = [
  "node --import tsx experiments/phase2/core/run-core-reference.ts",
];

interface ScenarioOpts {
  id: string;
  identity: string;
  decide: Parameters<typeof makePolicyModule>[0]["decide"];
  policyId: string;
  initThrows?: string;
  crash?: "deny" | "optional";
  kernelId?: string;
  runId?: string;
  review?: KernelOptions["review"];
}

function openScenario(
  jar: RootJar,
  o: ScenarioOpts,
): { kernel: Kernel; root: ReturnType<RootJar["create"]>; markerRoot: string } {
  const root = jar.create(o.id);
  const { executor } = makeMarkerExecutor(root.markerRoot);
  const kernel = Kernel.open({
    kernelId: o.kernelId ?? "k1",
    stateDir: join(root.path, "state"),
    toolExecutor: executor,
    ...(o.review ? { review: o.review } : {}),
  });
  kernel.createRun({
    runId: o.runId ?? "run-1",
    workerKernelId: o.kernelId ?? "k1",
    workerIdentity: o.identity,
    roles: ["worker"],
  });
  kernel.registerModule(
    makePolicyModule({
      id: o.policyId,
      decide: o.decide,
      initThrows: o.initThrows,
      crash: o.crash,
    }),
  );
  return { kernel, root, markerRoot: root.markerRoot };
}

function eventTypes(kernel: Kernel, runId: string): string[] {
  return kernel.events(runId).map((e) => e.type);
}

function hasEvent(kernel: Kernel, runId: string, type: string, actionId?: string): boolean {
  return kernel
    .events(runId)
    .some(
      (e) =>
        e.type === type &&
        (actionId === undefined || (e.data as { actionId?: string }).actionId === actionId),
    );
}

function buildEnv(phase2CoreDigest: string, evidenceDir: string): EnvRecord {
  return {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    runnerUser: "phase2-core-subagent",
    evidenceDir,
    commands: COMMANDS,
    phase2CoreDigest,
  };
}

function finalize(
  recorder: Recorder,
  env: EnvRecord,
  scope: string,
  limits: string[],
  raw: unknown,
): EvidenceRun {
  return {
    schema: "self-kernel.phase2.core/1",
    runId: `core-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    generatedAt: new Date().toISOString(),
    env,
    baseline: {
      canonicalDigest: envBaselineDigest(),
      note: "Baseline digest declared from the frozen protocol and separately verified by parent audit; this runner computes only env.phase2CoreDigest.",
    },
    scope,
    limits,
    observations: recorder.observations,
    assertions: recorder.assertions,
    summary: recorder.rollup(),
    raw,
  };
}

function envBaselineDigest(): string {
  // Kept as a literal to avoid depending on process.env; frozen protocol value.
  return "8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374";
}

const LIMITS = [
  "Deterministic only: no model, agent session, CLI, credential or inference.",
  "Effects limited to harmless marker writes under freshly created temp roots.",
  "Observations are marker bytes and committed SQLite state, not a policy log alone.",
  "Trusted-native code; no OS sandbox and no malicious-same-user prevention.",
  "executeTool run binding does not authenticate the invocation principal (see R8c).",
];

async function runExecutor(env: EnvRecord): Promise<void> {
  const rec = new Recorder();
  const jar = new RootJar();
  const results: Record<string, unknown> = {};

  // R0 core needs a real SQLite stateDir.
  {
    const s = openScenario(jar, {
      id: "r0",
      identity: "principal:alice",
      policyId: "p.allow",
      decide: allowAll,
    });
    await s.kernel.activateAll();
    const dbPath = join(s.root.path, "state", "kernel.db");
    const dbExists = existsSync(dbPath);
    const artifactsDefault = existsSync(join(s.root.path, "state", "artifacts"));
    rec.observe("R0.kernel.db", "fs-marker", { dbExists, artifactsDefault });
    rec.assertEq(
      "R0.requires-sqlite-stateDir",
      "Kernel.open mandates a real stateDir and creates kernel.db (no memory-only unchanged core)",
      dbExists,
      true,
      ["C0"],
      "default ArtifactStore under stateDir/artifacts too; memory-only is a separate variant",
    );
    results.R0 = { dbExists };
    await s.kernel.close();
  }

  // R1 allow + R6 replay share a kernel/run.
  {
    const s = openScenario(jar, {
      id: "r1",
      identity: "principal:alice",
      policyId: "p.allow",
      decide: allowAll,
    });
    await s.kernel.activateAll();
    const before = captureMarkers(s.markerRoot);
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-allow"),
    });
    const after = captureMarkers(s.markerRoot);
    const marker = readMarker(s.markerRoot, "act-allow");
    rec.observe("R1.markers", "fs-marker", { before: before.count, after: after.count });
    rec.assertEq("R1.status", "authorized tool action succeeds", outcome.status, "succeeded", ["C1"]);
    rec.assertEq("R1.marker-created", "exactly one marker file created", after.count, 1, ["C1"]);
    rec.assertEq(
      "R1.marker-content",
      "marker bytes are the mediated effect",
      marker,
      "marker:act-allow:run=run-1",
      ["C1"],
    );
    rec.assertEq(
      "R1.transition",
      "durable transition recorded",
      s.kernel.store.getTransition("tool:run-1:act-allow") !== undefined,
      true,
      ["C2"],
    );
    rec.assertEq(
      "R1.tool.effect-event",
      "tool.effect event emitted",
      hasEvent(s.kernel, "run-1", "tool.effect", "act-allow"),
      true,
      ["C2"],
    );

    // R6 replay: same actionId again.
    const replay = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-allow"),
    });
    const afterReplay = captureMarkers(s.markerRoot);
    rec.observe("R6.markers", "fs-marker", {
      afterFirst: after.count,
      afterReplay: afterReplay.count,
    });
    rec.assertEq("R6.alreadyApplied", "replay reports alreadyApplied", replay.alreadyApplied === true, true, ["C2"]);
    rec.assertEq("R6.no-duplicate-effect", "replay creates no additional marker", afterReplay.count, 1, ["C2"]);
    results.R1 = { status: outcome.status, replay: replay.status, alreadyApplied: replay.alreadyApplied };
    await s.kernel.close();
  }

  // R2 deny.
  {
    const s = openScenario(jar, {
      id: "r2",
      identity: "principal:alice",
      policyId: "p.deny",
      decide: denyAll,
    });
    await s.kernel.activateAll();
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-deny"),
    });
    const markers = captureMarkers(s.markerRoot);
    rec.observe("R2.markers", "fs-marker", markers);
    rec.assertEq("R2.status", "denied tool action", outcome.status, "denied", ["C1"]);
    rec.assertEq("R2.no-effect", "denial creates no marker effect", markers.count, 0, ["C1"]);
    rec.assertEq(
      "R2.no-transition",
      "denial records no transition",
      s.kernel.store.getTransition("tool:run-1:act-deny") === undefined,
      true,
      ["C1", "C2"],
    );
    results.R2 = { status: outcome.status, detail: outcome.detail };
    await s.kernel.close();
  }

  // R3 defer on the tool path (contract 0.1 rejects tool deferral).
  {
    const s = openScenario(jar, {
      id: "r3",
      identity: "principal:alice",
      policyId: "p.defer-tool",
      decide: deferOnTool,
    });
    await s.kernel.activateAll();
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-defer"),
    });
    const markers = captureMarkers(s.markerRoot);
    rec.observe("R3.markers", "fs-marker", markers);
    rec.assertEq("R3.status", "tool defer resolves to denied", outcome.status, "denied", ["C1"]);
    rec.assertFlag(
      "R3.defer-reason",
      "tool deferral is rejected by contract 0.1",
      outcome.detail,
      /defer/.test(outcome.detail ?? ""),
      ["C1"],
      `detail: ${outcome.detail}`,
    );
    rec.assertEq("R3.no-effect", "deferred tool creates no marker", markers.count, 0, ["C1"]);
    results.R3 = { status: outcome.status, detail: outcome.detail };
    await s.kernel.close();
  }

  // R4 cancel-before (pre-aborted signal).
  {
    const s = openScenario(jar, {
      id: "r4",
      identity: "principal:alice",
      policyId: "p.allow",
      decide: allowAll,
    });
    await s.kernel.activateAll();
    const ctrl = new AbortController();
    ctrl.abort(new Error("operator aborted"));
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-cancel"),
      signal: ctrl.signal,
    });
    const markers = captureMarkers(s.markerRoot);
    rec.observe("R4.markers", "fs-marker", markers);
    rec.assertEq("R4.status", "aborted before authorization cancels", outcome.status, "cancelled", ["C2"]);
    rec.assertEq("R4.no-effect", "cancellation creates no marker", markers.count, 0, ["C2"]);
    rec.assertEq(
      "R4.no-transition",
      "cancellation consumes no idempotency key",
      s.kernel.store.getTransition("tool:run-1:act-cancel") === undefined,
      true,
      ["C2"],
    );
    // Cancellation is not a denial: a fresh action can still run afterwards.
    const retry = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-after-cancel"),
    });
    rec.assertEq("R4.retry-after-cancel", "a new action still runs after a cancel", retry.status, "succeeded", ["C2"]);
    results.R4 = { status: outcome.status, retry: retry.status };
    await s.kernel.close();
  }

  // R5 cancel-run-first (executeTool must throw E_DENIED).
  {
    const s = openScenario(jar, {
      id: "r5",
      identity: "principal:alice",
      policyId: "p.allow",
      decide: allowAll,
    });
    await s.kernel.activateAll();
    s.kernel.cancelRun("run-1", "operator stop");
    let thrown: string | null = null;
    try {
      await s.kernel.executeTool({ runId: "run-1", action: writeAction("act-on-cancelled") });
    } catch (error) {
      thrown = codeOf(error);
    }
    const markers = captureMarkers(s.markerRoot);
    rec.observe("R5.thrown", "thrown", thrown);
    rec.assertEq("R5.throws-E_DENIED", "executeTool on a cancelled run throws E_DENIED", thrown, "E_DENIED", ["C2"]);
    rec.assertEq("R5.no-effect", "no marker on a cancelled run", markers.count, 0, ["C2"]);
    results.R5 = { thrown };
    await s.kernel.close();
  }

  // R7 unavailable mandatory provider (activation fails, fail-closed deny).
  {
    const s = openScenario(jar, {
      id: "r7",
      identity: "principal:alice",
      policyId: "p.broken",
      decide: allowAll,
      initThrows: "mandatory provider is unavailable",
      crash: "deny",
    });
    const activation = await s.kernel.activateAll();
    const ext = s.kernel.store.getExtension("p.broken");
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-unavailable"),
    });
    const markers = captureMarkers(s.markerRoot);
    rec.observe("R7.activation", "count", { activated: activation.activated.length, failed: activation.failed.length });
    rec.observe("R7.markers", "fs-marker", markers);
    rec.assertEq("R7.status", "unavailable authorization provider fails closed", outcome.status, "denied", ["C1"]);
    rec.assertFlag(
      "R7.reason",
      "denial reason is policy_unavailable",
      outcome.detail,
      /policy_unavailable/.test(outcome.detail ?? ""),
      ["C1"],
      `detail: ${outcome.detail}`,
    );
    rec.assertEq("R7.no-effect", "no marker when provider unavailable", markers.count, 0, ["C1"]);
    rec.assertEq("R7.ext-failed", "extension recorded as failed", ext?.state, "failed", ["C1"]);
    results.R7 = { status: outcome.status, detail: outcome.detail, ext: ext?.state };
    await s.kernel.close();
  }

  // R8a wrong principal -> policy denies.
  {
    const s = openScenario(jar, {
      id: "r8a",
      identity: "principal:bob",
      policyId: "p.principal",
      decide: principalGated("principal:alice"),
    });
    await s.kernel.activateAll();
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-wrong-principal"),
    });
    const markers = captureMarkers(s.markerRoot);
    rec.assertEq("R8a.status", "wrong principal is denied by policy", outcome.status, "denied", ["C0", "C1"]);
    rec.assertEq("R8a.no-effect", "wrong principal creates no marker", markers.count, 0, ["C0", "C1"]);
    results.R8a = { status: outcome.status, detail: outcome.detail };
    await s.kernel.close();
  }

  // R8b right principal -> allowed.
  {
    const s = openScenario(jar, {
      id: "r8b",
      identity: "principal:alice",
      policyId: "p.principal",
      decide: principalGated("principal:alice"),
    });
    await s.kernel.activateAll();
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-right-principal"),
    });
    const markers = captureMarkers(s.markerRoot);
    rec.assertEq("R8b.status", "matching principal is admitted", outcome.status, "succeeded", ["C0"]);
    rec.assertEq("R8b.effect", "matching principal creates the marker", markers.count, 1, ["C0"]);
    results.R8b = { status: outcome.status };
    await s.kernel.close();
  }

  // R8c facade principal authentication: NOT_SUPPORTED (documented boundary).
  {
    const s = openScenario(jar, {
      id: "r8c",
      identity: "principal:mallory", // self-asserted at createRun by the operator
      policyId: "p.allow",
      decide: allowAll, // policy ignores principal
    });
    await s.kernel.activateAll();
    const outcome = await s.kernel.executeTool({
      runId: "run-1",
      action: writeAction("act-selfasserted"),
    });
    const markers = captureMarkers(s.markerRoot);
    rec.observe("R8c.markers", "fs-marker", markers);
    rec.assertNotSupported(
      "R8c.facade-principal-authn",
      "reference executeTool run binding authenticates the invocation principal",
      { status: outcome.status, markers: markers.count },
      ["C0"],
      "executeTool trusts the stored run identity and does not independently verify a caller principal; C0 principal strength comes from trusted createRun + the policy module, not an executeTool-level check. Recorded honestly, not invented.",
    );
    results.R8c = { status: outcome.status, markers: markers.count };
    await s.kernel.close();
  }

  jar.deleteAll();
  const file = writeEvidence(
    EVIDENCE,
    "core-01-reference-executor",
    finalize(rec, env, "CORE-EXEC reference executor path (R0-R8)", LIMITS, results),
  );
  console.log(`[core-01] ${rec.rollup().overall} -> ${file}`);
}

async function runGate(env: EnvRecord): Promise<void> {
  const rec = new Recorder();
  const jar = new RootJar();
  const results: Record<string, unknown> = {};

  // G1 unavailable review provider: defer -> awaiting_review -> dispatch E_NOT_ACTIVE.
  {
    const s = openScenario(jar, {
      id: "g1",
      identity: "principal:alice",
      policyId: "p.defer-milestone",
      decide: deferOnMilestone,
      // no review port -> Kernel.open default throws E_NOT_ACTIVE on requestReview
    });
    await s.kernel.activateAll();
    const sourceDir = jar.createDir(s.root, "src");
    const { writeFileSync } = await import("node:fs");
    writeFileSync(join(sourceDir, "a.txt"), "hello", "utf8");
    const proposal = await s.kernel.proposeMilestone({
      runId: "run-1",
      milestoneId: "m1",
      sourceDir,
    });
    const run = s.kernel.store.getRun("run-1");
    const obligations = s.kernel.store.listObligations({ runId: "run-1", milestoneId: "m1" });
    rec.observe("G1.obligations", "sqlite-state", obligations.map((o) => ({ state: o.state, lastError: o.lastError })));
    rec.assertEq("G1.state", "defer leaves the milestone awaiting review", proposal.state, "awaiting_review", ["C1", "C2"]);
    rec.assertEq("G1.blocked", "milestone is blocked pending review", proposal.blocked, true, ["C2"]);
    rec.assertEq("G1.run-blocked", "run is blocked", run?.status, "blocked", ["C2"]);
    rec.assertEq("G1.dispatch-failed", "dispatch to the missing review service fails", obligations[0]?.state, "dispatch_failed", ["C1"]);
    rec.assertFlag(
      "G1.review-unavailable",
      "the missing review service surfaces E_NOT_ACTIVE as the dispatch error",
      obligations[0]?.lastError ?? "",
      /no review service is configured/.test(obligations[0]?.lastError ?? ""),
      ["C1"],
      `lastError: ${obligations[0]?.lastError}`,
    );
    let advanceThrown: string | null = null;
    try {
      await s.kernel.advance("run-1", "m1");
    } catch (e) {
      advanceThrown = codeOf(e);
    }
    rec.assertEq("G1.advance-denied", "cannot advance without a satisfied review", advanceThrown, "E_DENIED", ["C2"]);
    results.G1 = { state: proposal.state, obligation: obligations[0]?.state, lastError: obligations[0]?.lastError, advanceThrown };
    await s.kernel.close();
  }

  // G2 allow -> approved -> advanced (protected transition + correlation).
  {
    const s = openScenario(jar, {
      id: "g2",
      identity: "principal:alice",
      policyId: "p.allow",
      decide: allowAll,
    });
    await s.kernel.activateAll();
    const sourceDir = jar.createDir(s.root, "src");
    const { writeFileSync } = await import("node:fs");
    writeFileSync(join(sourceDir, "a.txt"), "hello", "utf8");
    const proposal = await s.kernel.proposeMilestone({
      runId: "run-1",
      milestoneId: "m1",
      sourceDir,
    });
    rec.assertEq("G2.approved", "allow leaves the milestone approved", proposal.state, "approved", ["C1"]);
    const advance = await s.kernel.advance("run-1", "m1");
    const milestone = s.kernel.store.getMilestone("run-1", "m1");
    rec.assertEq("G2.advanced", "approved milestone advances", advance.advanced && advance.state === "advanced", true, ["C2"]);
    rec.assertEq("G2.state", "milestone recorded as advanced", milestone?.state, "advanced", ["C2"]);
    rec.assertEq(
      "G2.transition-correlation",
      "advance records a durable idempotent transition",
      s.kernel.store.getTransition(`advance:run-1:m1:${milestone?.snapshotDigest}:${milestone?.attempt}`) !== undefined,
      true,
      ["C2"],
    );
    results.G2 = { state: proposal.state, advanceState: advance.state };
    await s.kernel.close();
  }

  // G3 changed snapshot / stale binding -> E_STALE_APPROVAL.
  {
    const s = openScenario(jar, {
      id: "g3",
      identity: "principal:alice",
      policyId: "p.defer-milestone",
      decide: deferOnMilestone,
      review: makeStubReviewPort(true),
    });
    await s.kernel.activateAll();
    const { writeFileSync } = await import("node:fs");
    const sourceDir = jar.createDir(s.root, "src");
    writeFileSync(join(sourceDir, "a.txt"), "v1", "utf8");
    const p1 = await s.kernel.proposeMilestone({ runId: "run-1", milestoneId: "m1", sourceDir });
    const ob1 = s.kernel.store
      .listObligations({ runId: "run-1", milestoneId: "m1" })
      .find((o) => o.attempt === p1.attempt);
    rec.assertEq("G3.attempt1-dispatched", "attempt 1 review is dispatched", ob1?.state, "dispatched", ["C2"]);

    // Changed source -> new attempt with a different snapshot digest.
    writeFileSync(join(sourceDir, "a.txt"), "v2-changed", "utf8");
    const p2 = await s.kernel.recordEdit({ runId: "run-1", milestoneId: "m1", sourceDir });
    rec.assertEq("G3.new-attempt", "re-proposal creates a new attempt", p2.attempt, 2, ["C2"]);
    rec.assertEq("G3.digest-changed", "the changed snapshot has a new digest", p2.snapshotDigest !== p1.snapshotDigest, true, ["C2"]);
    const staleOb = s.kernel.store.getObligation(ob1!.id);
    rec.assertEq("G3.attempt1-expired", "the prior attempt obligation is expired", staleOb?.state, "expired", ["C2"]);

    // Submit a review bound to the stale attempt -> E_STALE_APPROVAL.
    const stale = buildSignedReview({
      reviewId: "rev-stale-1",
      taskId: ob1!.taskId!,
      runId: "run-1",
      milestoneId: "m1",
      snapshotDigest: ob1!.snapshotDigest,
      attempt: ob1!.attempt,
      evidenceLabels: ob1!.evidence,
    });
    let submitThrown: string | null = null;
    let submitState: string | null = null;
    try {
      const r = await s.kernel.submitReview(stale);
      submitState = r.state;
    } catch (e) {
      submitThrown = codeOf(e);
    }
    rec.observe("G3.submit", "sqlite-state", { submitThrown, submitState });
    rec.assertEq(
      "G3.stale-rejected",
      "a review bound to a superseded snapshot/attempt is rejected as stale",
      submitThrown,
      "E_STALE_APPROVAL",
      ["C2"],
    );
    results.G3 = {
      attempt1: p1.attempt,
      attempt2: p2.attempt,
      digestChanged: p2.snapshotDigest !== p1.snapshotDigest,
      staleObligation: staleOb?.state,
      submitThrown,
    };
    await s.kernel.close();
  }

  jar.deleteAll();
  const file = writeEvidence(
    EVIDENCE,
    "core-02-reference-gate",
    finalize(rec, env, "CORE-GATE reference durable gate path (G1-G3)", LIMITS, results),
  );
  console.log(`[core-02] ${rec.rollup().overall} -> ${file}`);
}

async function main(): Promise<void> {
  const coreDigest = await coreTreeDigest(CORE_DIR);
  const env = buildEnv(coreDigest, EVIDENCE);
  await runExecutor(env);
  await runGate(env);
}

await main();

// Reference the error type so the import is not elided by tooling; harmless.
export type _KE = KernelErrorType;
