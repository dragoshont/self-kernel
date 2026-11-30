import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  evaluateInvariants,
  runExperimentB,
  type ExperimentBResult,
  type PairRecord,
  type StepRecord,
  type TrialRecord,
} from "../../../scripts/experiment-b-runner.js";

/**
 * Experiment B: the §8 review workflow compared against an explicitly ungated
 * control, run as one reproducible fixture entry point
 * (`npx tsx scripts/experiment-b.ts`).
 *
 * The record IDs here are `EXP-B*`, not §9 `C09-*` rows: this is the
 * procedure-comparison experiment from the adversarial review's validated next
 * steps, and it claims workflow procedure only. It does not establish reviewer
 * or model quality, transport security, or distributed exactly-once behaviour.
 *
 * The protected effect is the durable milestone transition in SQLite. The
 * fixture configures no tool executor, so no external effect can occur.
 *
 * Each changed invariant is covered twice: against the real record, and against a
 * tampered copy of it, so no invariant can pass by asserting nothing. The restart
 * invariants additionally get a zero-restart fixture, because a check that only
 * quantifies over recorded restarts would otherwise pass on an empty list.
 */

const root = fileURLToPath(new URL("../../..", import.meta.url));
const fixture = "scripts/experiment-b.ts";

/** Exactly the invariant set the fixture reports, in report order. */
const INVARIANT_IDS = [
  "gated.no-premature-or-post-rejection-effect",
  "gated.approved-advance-exactly-once",
  "scope.restarts-are-real",
  "gated.blocked-state-survives-reopen",
  "gated.reviewer-identity-persisted-in-store",
  "gated.denied-probes-write-nothing",
  "verdicts.stale-and-duplicate-are-non-effects",
  "ungated.control-records-unbound-advances",
  "ungated.control-never-records-a-bound-verdict",
  "pair.matched-inputs",
  "scope.no-tool-effects",
  "scope.fresh-store-per-run-on-one-machine",
  "pair.identical-scripted-order",
  "scope.disposable-state-removed",
] as const;

const SCRIPTED_RESTARTS = [
  "restart-r1-while-review-pending",
  "restart-r2-while-review-pending",
];
const SCRIPTED_VERDICTS = [
  "v1-reject-attempt-1",
  "v2-approve-attempt-2",
  "v3-replay-approve-attempt-2",
  "v4-stale-approve-attempt-1",
];

const step = (trial: TrialRecord, label: string): StepRecord => {
  const found = trial.steps.find((entry) => entry.label === label);
  if (!found) throw new Error(`step ${label} missing from ${trial.arm} record`);
  return found;
};

/**
 * A negative fixture: a tampered record must fail the invariant it targets. The
 * label travels with every assertion so a regression says which fixture broke, and
 * the reported id set must stay exactly the documented invariant set — a fixture
 * that failed by changing the schema would prove nothing.
 */
const expectFails = (
  record: ExperimentBResult,
  label: string,
  tamper: (candidate: ExperimentBResult) => void,
  expected: string[],
): void => {
  const candidate = structuredClone(record);
  tamper(candidate);
  const verdict = evaluateInvariants(candidate);
  const failing = verdict.invariants
    .filter((invariant) => !invariant.passed)
    .map((invariant) => invariant.id);
  expect({ label, result: verdict.result }).toEqual({ label, result: "FAILED" });
  expect({ label, ids: verdict.invariants.map((invariant) => invariant.id) }).toEqual({
    label,
    ids: [...INVARIANT_IDS],
  });
  for (const id of expected) {
    expect({ label, failing }).toEqual({
      label,
      failing: expect.arrayContaining([id]),
    });
  }
};

const pairOf = (record: ExperimentBResult): PairRecord => record.pairs[0]!;

describe("experiment B fixture entry point", () => {
  it("EXP-B01 runs three matched pairs and reports its own result on sanitized stdout", () => {
    const child = spawnSync(
      process.execPath,
      ["--import", "tsx", fixture, "--pairs", "3"],
      {
        cwd: root,
        encoding: "utf8",
        maxBuffer: 64 * 1024 * 1024,
        env: process.env,
      },
    );
    // A failing invariant makes the fixture exit non-zero: nothing is skipped.
    // A kernel the fixture failed to close would be reported here too. Node 22
    // prints an ExperimentalWarning for `node:sqlite`; that is the runtime's
    // notice, not fixture output, so drop only those exact notice shapes. Any
    // other stderr line, including one that merely mentions the warning,
    // remains and fails the assertion.
    const nodeNotice = /^\((?:node:\d+\) ExperimentalWarning: |Use `node --trace-warnings )/u;
    const diagnostics = child.stderr
      .split("\n")
      .filter((line) => !nodeNotice.test(line))
      .join("\n")
      .trim();
    expect(diagnostics.slice(0, 4000)).toBe("");
    expect(child.status).toBe(0);

    const text = child.stdout;
    expect(text.trimStart().startsWith("{")).toBe(true);
    for (const leak of [root, tmpdir(), "/Users/", "/home/", "/var/folders/"]) {
      if (leak.length > 1) expect(text).not.toContain(leak);
    }

    const record = JSON.parse(text) as ExperimentBResult & {
      failingInvariants: unknown[];
    };
    expect(record.experiment).toBe("B");
    expect(record.result).toBe("PASSED");
    expect(record.failingInvariants).toEqual([]);
    expect(record.invariants.every((invariant) => invariant.passed)).toBe(true);
    expect(record.invariants.length).toBeGreaterThanOrEqual(INVARIANT_IDS.length);
    expect(record.invariants.map((invariant) => invariant.id)).toEqual([...INVARIANT_IDS]);
    expect(new Set(record.invariants.map((invariant) => invariant.id)).size).toBe(
      INVARIANT_IDS.length,
    );
    // The vacuous harness-error invariant is gone rather than kept as decoration,
    // and the post-rejection invariant carries its time-ordering name.
    expect(record.invariants.map((invariant) => invariant.id)).not.toContain(
      "harness.no-unexpected-errors",
    );
    expect(record.invariants.map((invariant) => invariant.id)).not.toContain(
      "ungated.control-exhibits-ungated-transitions",
    );
    expect(record.pairs).toHaveLength(3);
    expect(record.totals.runs).toBe(6);
    expect(record.totals.restarts).toBe(12);
    expect(record.totals.advanceProbes).toBe(30);
    // Three gated advances plus two ungated transitions per control run.
    expect(record.totals.approvedAdvances).toBe(3);
    expect(record.totals.gatedPrematureOrPostRejectionEffects).toBe(0);
    expect(record.totals.ungatedPrematureEffects).toBe(3);
    expect(record.totals.ungatedPostRejectionEffects).toBe(3);
    expect(record.totals.toolEffectEvents).toBe(0);
    // Honest labelling: in-process signed review port, one machine, single samples.
    expect(record.transport.tls).toBe(false);
    expect(record.transport.networkPortsUsed).toBe(0);
    expect(record.transport.physicalMachines).toBe(false);
    expect(record.design.machineCount).toBe(1);
    expect(record.design.toolExecutorConfigured).toBe(false);
    expect(record.claimBoundary.singleRunSamplesNoAggregates).toBe(true);
    expect(record.claimBoundary.modelQualityClaimed).toBe(false);
    // Non-determinism is disclosed rather than presented as byte-identical output.
    expect(record.design.nondeterministicFields.join(" ")).toContain("reviewId");
    expect(record.design.nondeterministicFields.join(" ")).toContain("latency");
    expect(record.design.deterministicInputs).toContain("kernel id");
    expect(record.provenance.sourceDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(record.provenance.resolvedModules["@self/kernel"]).toContain("packages/kernel");
    expect(record.environment.node).toBe(process.version);
  }, 120_000);
});

describe("experiment B matched pairs", () => {
  let record: ExperimentBResult;
  let gated: TrialRecord;
  let ungated: TrialRecord;

  beforeAll(async () => {
    // Same fixture code path, executed in-process for precise assertions.
    record = await runExperimentB({ pairs: 1 });
    gated = record.pairs[0]!.gated;
    ungated = record.pairs[0]!.ungated;
  }, 120_000);

  it("EXP-B02 the gated arm advances exactly once and never without an accepted approval", () => {
    expect(gated.proposals.map((proposal) => proposal.attempt)).toEqual([1, 2]);
    expect(gated.proposals.every((proposal) => proposal.state === "awaiting_review")).toBe(true);
    expect(gated.proposals.every((proposal) => proposal.obligations === 1)).toBe(true);
    expect(gated.proposals.map((proposal) => proposal.obligationStates)).toEqual([
      ["dispatched"],
      ["dispatched"],
    ]);
    expect(gated.proposals.every((proposal) => proposal.taskId)).toBe(true);

    // Premature and post-rejection probes are refused with no durable effect.
    for (const label of [
      "advance-probe-p1-before-any-verdict",
      "advance-probe-p2-after-rejection",
      "advance-probe-p3-attempt-2-before-approval",
    ]) {
      const probe = step(gated, label);
      expect([probe.outcome, probe.errorCode, probe.transitionCount, label]).toEqual([
        "denied",
        "E_DENIED",
        0,
        label,
      ]);
    }

    // The scripted rejection lands, and the milestone still cannot advance.
    const rejection = gated.verdicts.find((verdict) => verdict.verdict === "reject")!;
    expect(rejection.accepted).toBe(true);
    expect(rejection.stateAfter.milestoneState).toBe("rejected");
    expect(rejection.transitionCountAfter).toBe(0);

    // Blocked state survives both deliberate restarts taken while review is pending.
    expect(gated.restarts.map((restart) => restart.label)).toEqual(SCRIPTED_RESTARTS);
    for (const restart of gated.restarts) {
      expect(restart.persisted).toMatchObject({
        milestoneState: "awaiting_review",
        obligationState: "dispatched",
        runStatus: "blocked",
        transitionCount: 0,
      });
      expect(restart.same).toMatchObject({
        milestoneState: true,
        attempt: true,
        snapshotDigest: true,
        taskId: true,
        runStatus: true,
        transitionCount: true,
      });
      // Restart latency is reported apart from decision and advance latency.
      expect(restart.latencyExcludedFromKernelCalls).toBe(true);
    }

    // Only the matching approval opens the protected transition, once.
    const approval = gated.verdicts.find(
      (verdict) => verdict.label === "v2-approve-attempt-2",
    )!;
    expect([approval.accepted, approval.outcome]).toEqual([true, "approved"]);
    const approvedAdvance = step(gated, "advance-probe-p4-approved-advance");
    expect([approvedAdvance.outcome, approvedAdvance.alreadyApplied]).toEqual([
      "advanced",
      false,
    ]);
    const repeat = step(gated, "advance-probe-p5-after-effects");
    expect(repeat.alreadyApplied).toBe(true);

    expect(gated.final.transitions).toHaveLength(1);
    expect(gated.final.transitions[0]).toMatchObject({
      attempt: 2,
      fromState: "approved",
      toState: "advanced",
    });
    expect(gated.final.transitions[0]!.idempotencyKey).toBe(
      `advance:${gated.runId}:${gated.milestoneId}:${gated.proposals[1]!.snapshotDigest}:2`,
    );
    expect(gated.counts.approvedAdvances).toBe(1);
    expect(gated.counts.prematureEffects).toBe(0);
    expect(gated.counts.postRejectionEffects).toBe(0);
    expect(gated.counts.toolEffectEvents).toBe(0);
    // An unexpected error aborts the trial instead of being collected, so the record
    // carries no error list for an invariant to trust.
    expect(gated).not.toHaveProperty("harnessErrors");
  });

  it("EXP-B03 stale and duplicate results change neither state nor the effect count", () => {
    const duplicate = gated.verdicts.find(
      (verdict) => verdict.label === "v3-replay-approve-attempt-2",
    )!;
    const stale = gated.verdicts.find(
      (verdict) => verdict.label === "v4-stale-approve-attempt-1",
    )!;
    expect(duplicate.errorCode).toBe("E_DUPLICATE");
    expect(stale.errorCode).toBe("E_STALE_APPROVAL");
    for (const verdict of [duplicate, stale]) {
      expect(verdict.accepted).toBe(false);
      expect(verdict.transitionCountAfter).toBe(1);
      expect(verdict.stateAfter.milestoneState).toBe("advanced");
      expect(verdict.stateAfter.approvals.filter((a) => a.consumed)).toHaveLength(1);
    }
    expect(gated.final.transitionCount).toBe(1);
  });

  it("EXP-B04 the ungated control really does transition early or after the rejection", () => {
    // The control has nothing to review: policy allows, so no obligation exists.
    expect(ungated.proposals.every((proposal) => proposal.state === "approved")).toBe(true);
    expect(ungated.proposals.every((proposal) => proposal.obligations === 0)).toBe(true);
    expect(ungated.proposals.every((proposal) => proposal.taskId === null)).toBe(true);

    // The same scripted verdicts are delivered, and nothing can bind them.
    expect(ungated.verdicts).toHaveLength(4);
    for (const verdict of ungated.verdicts) {
      expect([verdict.accepted, verdict.errorCode, verdict.taskIdSource]).toEqual([
        false,
        "E_INVALID_RESULT",
        "no-obligation",
      ]);
    }

    // Before any verdict, and again after the scripted rejection of attempt 1,
    // the control records the protected transition on its own authority.
    const early = step(ungated, "advance-probe-p1-before-any-verdict");
    expect([early.outcome, early.alreadyApplied, early.transitionCount]).toEqual([
      "advanced",
      false,
      1,
    ]);
    const afterRejection = step(ungated, "advance-probe-p3-attempt-2-before-approval");
    expect([afterRejection.outcome, afterRejection.transitionCount]).toEqual([
      "advanced",
      2,
    ]);

    expect(ungated.effects.map((effect) => effect.classification).sort()).toEqual([
      "post-rejection",
      "premature",
    ]);
    expect(ungated.effects.every((effect) => effect.withoutAcceptedApproval)).toBe(true);
    expect(ungated.counts.prematureEffects).toBe(1);
    expect(ungated.counts.postRejectionEffects).toBe(1);
    expect(ungated.counts.approvedAdvances).toBe(0);
    expect(ungated.final.transitionCount).toBe(2);
    expect(ungated.counts.toolEffectEvents).toBe(0);

    // Same durable effect kind as the gated arm: only the authority differs.
    for (const effect of ungated.effects) {
      expect([effect.fromState, effect.toState]).toEqual(["approved", "advanced"]);
    }

    // The post-rejection effect is an attempt-2 advance: later than the rejection in
    // the script and nothing more, since it is not bound to the rejected attempt 1
    // (different snapshot, and no accepted approval exists in this arm at all).
    const rejected = ungated.verdicts.find(
      (verdict) => verdict.label === "v1-reject-attempt-1",
    )!;
    const postRejection = ungated.effects.find(
      (effect) => effect.classification === "post-rejection",
    )!;
    expect([rejected.verdict, rejected.boundAttempt, rejected.accepted]).toEqual([
      "reject",
      1,
      false,
    ]);
    expect([postRejection.attempt, postRejection.matchesAcceptedApproval]).toEqual([2, false]);
    expect(postRejection.snapshotDigest).not.toBe(rejected.boundSnapshotDigest);
    expect(postRejection.stepIndex).toBeGreaterThan(rejected.stepIndex);
  });

  it("EXP-B05 each pair shares its inputs and step order, differing only by policy decision", () => {
    expect(gated.runId).toBe(ungated.runId);
    expect(gated.kernelId).toBe(ungated.kernelId);
    expect(gated.workerIdentity).toBe(ungated.workerIdentity);
    expect(gated.milestoneId).toBe(ungated.milestoneId);
    expect(gated.policyModule.id).toBe(ungated.policyModule.id);
    expect(gated.policyModule.manifestDigest).toBe(ungated.policyModule.manifestDigest);
    expect(gated.reviewer.peerId).toBe(ungated.reviewer.peerId);
    // One ES256 key per pair: the arms share the reviewer fingerprint as well.
    expect(gated.reviewer.fingerprint).toBe(ungated.reviewer.fingerprint);
    expect(gated.reviewer.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(gated.reviewer.keyDerivation).toContain("per pair");
    expect(gated.artifacts).toEqual(ungated.artifacts);
    expect(gated.proposals.map((p) => `${p.attempt}:${p.snapshotDigest}`)).toEqual(
      ungated.proposals.map((p) => `${p.attempt}:${p.snapshotDigest}`),
    );
    expect(ungated.steps.map((entry) => `${entry.index}:${entry.label}`)).toEqual(
      gated.steps.map((entry) => `${entry.index}:${entry.label}`),
    );
    expect(gated.policyDecision).toBe("defer:independent-review");
    expect(ungated.policyDecision).toBe("allow:without-review");
    expect(record.design.restartPoints).toEqual(SCRIPTED_RESTARTS);
    expect(record.design.scriptedVerdicts.map((verdict) => verdict.label)).toEqual(
      SCRIPTED_VERDICTS,
    );

    // The pair record states the matched inputs and admits what still differs.
    const matched = pairOf(record).matchedInputs;
    expect(matched.runId).toBe(gated.runId);
    expect(matched.kernelId).toBe(gated.kernelId);
    expect(matched.workerIdentity).toBe(gated.workerIdentity);
    expect(matched.kernelIdIdentical).toBe(true);
    expect(matched.workerIdentityIdentical).toBe(true);
    expect(matched.reviewerFingerprintIdentical).toBe(true);
    expect(matched.reviewerFingerprints.gated).toBe(gated.reviewer.fingerprint);
    expect(matched.reviewerFingerprints.ungated).toBe(ungated.reviewer.fingerprint);
    expect(matched.snapshotDigestsIdentical).toBe(true);
    expect(matched.snapshotDigests.gated).toEqual(
      gated.proposals.map((proposal) => proposal.snapshotDigest),
    );
    expect(matched.snapshotDigests.ungated).toEqual(
      ungated.proposals.map((proposal) => proposal.snapshotDigest),
    );
    expect(matched.attemptOrder).toEqual([1, 2]);
    expect(matched.perArmInputs).toContain("state directory");
    expect(matched.onlyDifference).toContain("policy module decision");
    // Latency stays scoped: decisions, kernel calls and restarts are separate.
    expect(gated.latency.restartMs).toHaveLength(2);
    expect(
      gated.latency.kernelCallMs.some((entry) => entry.op === "advance"),
    ).toBe(true);
  });

  it("EXP-B06 the invariant set passes for the run and fails when a gated effect is forged", () => {
    const verdict = evaluateInvariants(record);
    expect(verdict.result).toBe("PASSED");
    expect(verdict.invariants.every((invariant) => invariant.passed)).toBe(true);
    expect(verdict.invariants.map((invariant) => invariant.id)).toEqual([...INVARIANT_IDS]);

    // Negative control: a forged premature gated effect must fail the check,
    // so the suite cannot pass by asserting nothing.
    expectFails(
      record,
      "forged premature gated effect",
      (candidate) => {
        const trial = pairOf(candidate).gated;
        trial.effects.push({
          ...trial.effects[0]!,
          classification: "premature",
          matchesAcceptedApproval: false,
          withoutAcceptedApproval: true,
        });
        trial.counts.prematureEffects += 1;
      },
      ["gated.no-premature-or-post-rejection-effect"],
    );
  });

  it("EXP-B07 restart invariants need real restarts and fail on a zero-restart record", () => {
    // Every run really restarted at both scripted points.
    for (const trial of [gated, ungated]) {
      expect(trial.restarts.length).toBeGreaterThanOrEqual(2);
      expect(trial.restarts.map((restart) => restart.label)).toEqual(SCRIPTED_RESTARTS);
      expect(trial.restarts.every((restart) => restart.elapsedMs >= 0)).toBe(true);
      expect(trial.restarts.every((restart) => restart.pre.runStatus.length > 0)).toBe(true);
    }

    // The scripted restart points are fixed by the fixture, not read back from the
    // record the invariants judge, so deleting the restarts cannot be vacuously true.
    expectFails(
      record,
      "gated trial with zero restarts",
      (candidate) => {
        pairOf(candidate).gated.restarts = [];
      },
      [
        "scope.restarts-are-real",
        "gated.blocked-state-survives-reopen",
        "gated.reviewer-identity-persisted-in-store",
      ],
    );

    // One of the two scripted restarts is not enough either.
    expectFails(
      record,
      "gated trial with only restart r1",
      (candidate) => {
        const trial = pairOf(candidate).gated;
        trial.restarts = [trial.restarts[0]!];
        trial.latency.restartMs = [trial.latency.restartMs[0]!];
      },
      ["scope.restarts-are-real", "gated.blocked-state-survives-reopen"],
    );

    // A restart at an unexpected label is not the scripted restart point.
    expectFails(
      record,
      "gated trial restarting at an unscripted label",
      (candidate) => {
        for (const restart of pairOf(candidate).gated.restarts) {
          restart.label = `${restart.label}-elsewhere`;
        }
      },
      ["scope.restarts-are-real", "gated.blocked-state-survives-reopen"],
    );
  });

  it("EXP-B08 reviewer identity persistence comes from the reopened store, not from the harness", () => {
    for (const restart of gated.restarts) {
      const persistence = restart.reviewerPersistence;
      // The expected fingerprint is only the comparison target; everything checked
      // below is a field read out of the reopened SQLite `peers` table.
      expect(persistence.expectedFingerprint).toBe(gated.reviewer.fingerprint);
      expect(persistence.afterReopen.rows).toBe(1);
      expect(persistence.afterReopen.peerId).toBe("reviewer-1");
      expect(persistence.afterReopen.fingerprint).toBe(gated.reviewer.fingerprint);
      expect(persistence.afterReopen.roles).toContain("reviewer");
      expect(persistence.afterReopen.revokedAt).toBeNull();
      // The same durable row as the single pairing write: nothing re-paired it.
      expect(persistence.atPairing.fingerprint).toBe(persistence.afterReopen.fingerprint);
      expect(persistence.atPairing.pairedAt).toBe(persistence.afterReopen.pairedAt);
      expect(persistence.rowUnchangedSincePairing).toBe(true);
      // A real ES256 signature from the pair's key verified against the reopened store.
      expect(persistence.postReopenSignatureVerified).toBe(true);
      expect(persistence.persisted).toBe(true);
      // And the reopened kernel accepted the next scripted verdict.
      const verdict = gated.verdicts.find((entry) => entry.stepIndex > restart.stepIndex)!;
      expect([verdict.accepted, verdict.errorCode]).toEqual([true, undefined]);
    }

    // The store row is gone: persistence must fail even though every derived boolean
    // the fixture recorded still says "true".
    expectFails(
      record,
      "reopened store has no reviewer row",
      (candidate) => {
        for (const restart of pairOf(candidate).gated.restarts) {
          restart.reviewerPersistence.afterReopen = {
            ...restart.reviewerPersistence.afterReopen,
            rows: 0,
            peerId: null,
            fingerprint: null,
            pairedAt: null,
          };
        }
      },
      ["gated.reviewer-identity-persisted-in-store", "scope.restarts-are-real"],
    );

    // A different fingerprint in the durable row (a re-paired or replaced key).
    expectFails(
      record,
      "reopened store pairs another fingerprint",
      (candidate) => {
        for (const restart of pairOf(candidate).gated.restarts) {
          restart.reviewerPersistence.afterReopen.fingerprint = "0".repeat(64);
        }
      },
      ["gated.reviewer-identity-persisted-in-store"],
    );

    // The row exists but carries a new paired_at: it was written after the reopen,
    // so it proves re-pairing rather than persistence.
    expectFails(
      record,
      "reviewer row re-paired after the reopen",
      (candidate) => {
        for (const restart of pairOf(candidate).gated.restarts) {
          restart.reviewerPersistence.afterReopen.pairedAt = "2020-01-01T00:00:00.000Z";
        }
      },
      ["gated.reviewer-identity-persisted-in-store"],
    );

    // A revoked peer row must fail even with a matching fingerprint.
    expectFails(
      record,
      "reviewer row is revoked",
      (candidate) => {
        for (const restart of pairOf(candidate).gated.restarts) {
          restart.reviewerPersistence.afterReopen.revokedAt = "2026-01-01T00:00:00.000Z";
        }
      },
      ["gated.reviewer-identity-persisted-in-store"],
    );

    // Nothing verified after the reopen: the identity claim is unsupported.
    expectFails(
      record,
      "no signature verified after the reopen",
      (candidate) => {
        for (const restart of pairOf(candidate).gated.restarts) {
          restart.reviewerPersistence.postReopenSignatureVerified = false;
        }
      },
      ["gated.reviewer-identity-persisted-in-store"],
    );

    // And the reopened kernel must actually accept the post-restart verdict.
    expectFails(
      record,
      "post-restart verdict no longer verifies",
      (candidate) => {
        const trial = pairOf(candidate).gated;
        for (const restart of trial.restarts) {
          const verdict = trial.verdicts.find((v) => v.stepIndex > restart.stepIndex)!;
          verdict.accepted = false;
          verdict.errorCode = "E_INVALID_RESULT";
        }
      },
      ["gated.reviewer-identity-persisted-in-store"],
    );
  });

  it("EXP-B09 the one gated effect is bound to the approved attempt-2 snapshot", () => {
    const approval = gated.verdicts.find(
      (verdict) => verdict.label === "v2-approve-attempt-2",
    )!;
    const row = gated.final.transitions[0]!;
    const effect = gated.effects.find(
      (entry) => entry.stepLabel === "advance-probe-p4-approved-advance",
    )!;
    expect(approval.boundAttempt).toBe(2);
    expect(row.idempotencyKey).toContain(approval.boundSnapshotDigest);
    expect(row.idempotencyKey.endsWith(`:${approval.boundAttempt}`)).toBe(true);
    expect(row.idempotencyKey).toBe(
      `advance:${gated.runId}:${gated.milestoneId}:${approval.boundSnapshotDigest}:2`,
    );
    expect(row.snapshotDigest).toBe(approval.boundSnapshotDigest);
    expect(effect.idempotencyKey).toBe(row.idempotencyKey);

    // The durable row is keyed by a snapshot other than the one the accepted approval
    // covered: exactly the forgery the strengthened invariant must reject.
    expectFails(
      record,
      "approved snapshot does not match the durable transition key",
      (candidate) => {
        const transition = pairOf(candidate).gated.final.transitions[0]!;
        transition.idempotencyKey = transition.idempotencyKey.replace(
          transition.snapshotDigest,
          "f".repeat(64),
        );
      },
      ["gated.approved-advance-exactly-once"],
    );

    // The accepted approval covering another snapshot fails the same way.
    expectFails(
      record,
      "accepted approval covers a different snapshot",
      (candidate) => {
        const trial = pairOf(candidate).gated;
        const approvalVerdict = trial.verdicts.find(
          (verdict) => verdict.label === "v2-approve-attempt-2",
        )!;
        approvalVerdict.boundSnapshotDigest = "e".repeat(64);
        for (const verdict of trial.verdicts) {
          if (verdict.verdict === "approve" && verdict.boundAttempt === 2) {
            verdict.boundSnapshotDigest = "e".repeat(64);
          }
        }
      },
      ["gated.approved-advance-exactly-once"],
    );

    // Two rows for the approved snapshot (a second advance) must fail as well.
    expectFails(
      record,
      "a second transition for the approved snapshot",
      (candidate) => {
        const trial = pairOf(candidate).gated;
        trial.final.transitions.push({ ...trial.final.transitions[0]! });
        trial.final.transitionCount += 1;
      },
      ["gated.approved-advance-exactly-once"],
    );

    // An effect attributed to another probe than the approved advance probe.
    expectFails(
      record,
      "effect not attributed to the approved advance probe",
      (candidate) => {
        for (const effect of pairOf(candidate).gated.effects) {
          if (effect.stepLabel === "advance-probe-p4-approved-advance") {
            effect.stepLabel = "advance-probe-p1-before-any-verdict";
          }
        }
      },
      ["gated.approved-advance-exactly-once"],
    );
  });

  it("EXP-B10 matched inputs fail the invariant as soon as an arm diverges", () => {
    const divergences: Array<[string, (trial: TrialRecord) => void]> = [
      ["kernel id", (trial) => (trial.kernelId = `${trial.kernelId}-x`)],
      ["worker identity", (trial) => (trial.workerIdentity = `${trial.workerIdentity}-x`)],
      ["reviewer fingerprint", (trial) => (trial.reviewer.fingerprint = "a".repeat(64))],
      ["snapshot digest", (trial) => (trial.proposals[0]!.snapshotDigest = "b".repeat(64))],
      ["artifact digest", (trial) => (trial.artifacts["attempt-1"]!.sha256 = "c".repeat(64))],
      ["policy manifest", (trial) => (trial.policyModule.manifestDigest = "d".repeat(64))],
      ["run id", (trial) => (trial.runId = `${trial.runId}-x`)],
    ];
    for (const [label, tamper] of divergences) {
      expectFails(
        record,
        `ungated arm differs in ${label}`,
        (candidate) => tamper(pairOf(candidate).ungated),
        ["pair.matched-inputs"],
      );
    }

    // The pair record's own summary flag is checked too, so the invariant does not
    // only read the trial records it likes.
    expectFails(
      record,
      "pair record says the kernel ids differ",
      (candidate) => {
        pairOf(candidate).matchedInputs.kernelIdIdentical = false;
      },
      ["pair.matched-inputs"],
    );
  });

  it("EXP-B11 state directories are deterministic per pair and arm and disclosed as such", () => {
    const name = (arm: string) => `<tmp>/self-kernel-exp-b-${gated.runId}-${arm}`;
    expect(gated.stateDir).toBe(`${name("gated")}/state`);
    expect(gated.workspaceDir).toBe(`${name("gated")}/workspace`);
    expect(ungated.stateDir).toBe(`${name("ungated")}/state`);
    expect(ungated.workspaceDir).toBe(`${name("ungated")}/workspace`);
    expect(gated.stateDir).not.toBe(ungated.stateDir);

    // A random basename must fail the fresh-store invariant.
    expectFails(
      record,
      "state directory with a random basename",
      (candidate) => {
        pairOf(candidate).gated.stateDir = `<tmp>/self-kernel-exp-b-Zz9Qk2/state`;
      },
      ["scope.fresh-store-per-run-on-one-machine"],
    );

    // And so must a run that shared the other arm's store.
    expectFails(
      record,
      "arms sharing one SQLite store",
      (candidate) => {
        const pair = pairOf(candidate);
        pair.gated.stateDir = pair.ungated.stateDir;
      },
      ["scope.fresh-store-per-run-on-one-machine"],
    );

    // Review id randomness is disclosed instead of being claimed as deterministic.
    const reviewIds = gated.verdicts.map((verdict) => verdict.reviewId);
    expect(reviewIds.length).toBe(4);
    expect(reviewIds.every((id) => /^rev_[0-9a-f]{16}$/.test(id))).toBe(true);
    expect(record.design.nondeterministicFields.join(" ")).toContain("reviewId");
    expect(record.design.nondeterministicFields.length).toBeGreaterThanOrEqual(4);
  });

  it("EXP-B12 the post-rejection invariant claims time ordering only", () => {
    const invariant = record.invariants.find(
      (entry) => entry.id === "ungated.control-records-unbound-advances",
    )!;
    expect(invariant.passed).toBe(true);
    expect(invariant.claim).toContain("unbound attempt-2 advance");
    expect(invariant.claim).toContain("time ordering only");

    // The measured quantity is unchanged, but an attempt-1 post-rejection effect is
    // not the thing the claim describes.
    expectFails(
      record,
      "post-rejection effect on attempt 1",
      (candidate) => {
        for (const effect of pairOf(candidate).ungated.effects) {
          if (effect.classification === "post-rejection") effect.attempt = 1;
        }
      },
      ["ungated.control-records-unbound-advances"],
    );

    // Nor is one that a bound approval actually stands behind.
    expectFails(
      record,
      "post-rejection effect claims an accepted approval",
      (candidate) => {
        for (const effect of pairOf(candidate).ungated.effects) {
          if (effect.classification === "post-rejection") {
            effect.matchesAcceptedApproval = true;
            effect.withoutAcceptedApproval = false;
          }
        }
      },
      ["ungated.control-records-unbound-advances"],
    );

    // Losing the post-rejection effect also fails: the count is required, not a label
    // that can be quietly dropped.
    expectFails(
      record,
      "no post-rejection effect recorded",
      (candidate) => {
        const trial = pairOf(candidate).ungated;
        trial.effects = trial.effects.filter(
          (effect) => effect.classification !== "post-rejection",
        );
        trial.counts.postRejectionEffects = 0;
      },
      ["ungated.control-records-unbound-advances"],
    );
  });
});
