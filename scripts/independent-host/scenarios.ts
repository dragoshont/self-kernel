import assert from "node:assert/strict";
import { type ReviewResultPayload, type ReviewTaskRequest, type SignedReviewResult } from "@self/contracts";
import { IndependentPublisher, type ArtifactBytes, type AttemptBinding } from "./host.js";
import { ephemeralReviewer, FIXTURE_POLICY, FIXTURE_WORKER } from "./fixtures.js";
import { unchangedReviewPolicy } from "./review-policy.js";

export type FixtureReviewer = ReturnType<typeof ephemeralReviewer>;
export interface Counts { commits: number; catalogPublications: number | null }
export interface DriverStatus extends AttemptBinding {
  state: string;
  task?: ReviewTaskRequest;
  counts: Counts;
}
export interface ScenarioDriver {
  readonly effectKind: string;
  propose(files: ArtifactBytes[]): Promise<DriverStatus>;
  status(): DriverStatus;
  submit(signed: SignedReviewResult): Promise<DriverStatus>;
  publish(binding: AttemptBinding): Promise<{ alreadyApplied: boolean }>;
  restart(): Promise<void>;
  close(): Promise<void>;
  publications(): Array<{ path: string; base64: string }[]> | null;
}
export interface DriverOptions {
  directory: string;
  runId: string;
  milestoneId: string;
  reviewer: FixtureReviewer;
  grantArtifactRead?: boolean;
  /** Reference-driver negative control; discovery must never implicitly pair. */
  pairReviewer?: boolean;
}
export type DriverFactory = (options: DriverOptions) => Promise<ScenarioDriver>;

export const openIndependentDriver: DriverFactory = async (options) => {
  const open = () => IndependentPublisher.open({
    databasePath: `${options.directory}/publisher.db`,
    runId: options.runId, milestoneId: options.milestoneId, worker: FIXTURE_WORKER,
    policy: unchangedReviewPolicy(FIXTURE_POLICY), allowArtifactRead: options.grantArtifactRead !== false,
    reviewer: options.reviewer.identity, verifier: options.reviewer.verifier,
    dispatch: async (task) => ({
      accepted: true, taskId: task.taskId,
      reviewer: { kernelId: options.reviewer.identity.kernelId, spiffeId: options.reviewer.identity.spiffeId, role: "reviewer" },
    }),
  });
  let host = await open();
  const status = (): DriverStatus => {
    const state = host.status();
    return {
      ...state.milestone,
      task: state.tasks.find((task) => task.request.attempt === state.milestone.attempt)?.request,
      counts: { commits: state.counts.commits, catalogPublications: state.counts.effects },
    };
  };
  return {
    effectKind: "frozen-bytes-in-local-release-catalog",
    propose: async (files) => { await host.propose(files); return status(); },
    status,
    submit: async (signed) => { await host.submitReview(signed); return status(); },
    publish: (binding) => host.publish(binding),
    restart: async () => { await host.close(); host = await open(); },
    close: () => host.close(),
    publications: () => host.publications().map((publication) => publication.snapshot.contents),
  };
};

export interface StepEvidence {
  name: string;
  state: string;
  code: string | null;
  alreadyApplied?: boolean;
  counts: Counts;
}
export interface ScenarioEvidence {
  name: string;
  effectKind: string;
  steps: StepEvidence[];
  pendingRestart?: { sameTask: boolean; sameSnapshot: boolean; sameAttempt: boolean; stillBlocked: boolean };
  initialPendingRestart?: { sameTask: boolean; sameSnapshot: boolean; sameAttempt: boolean; stillBlocked: boolean };
  publishedFiles: Array<{ path: string; base64: string }[]> | null;
}

export class PublicApiBoundaryError extends Error {
  readonly evidence;
  constructor(records: ScenarioEvidence[]) {
    super("The reference reviewer was deliberately not paired for this negative control");
    this.name = "PublicApiBoundaryError";
    this.evidence = {
      result: "UNPAIRED_NEGATIVE_CONTROL" as const,
      completedScenarios: records.filter((record) => record.name !== "durable-review").map((record) => record.name),
      attemptedReviewResult: "signed reject from the configured, cryptographically verified reviewer",
      expectedWithPairing: "rejected",
      observedCode: "E_UNAUTHORIZED_PEER",
      missingPublicSeam: "explicit reviewer pairing was deliberately omitted",
      records,
    };
  }
}

/** Same fixture inputs and assertions; no reading reference implementation code. */
export async function runBehavioralScenarios(factory: DriverFactory, directory: string, reviewer: FixtureReviewer,
  options: { referencePairingBoundary?: boolean } = {}): Promise<ScenarioEvidence[]> {
  const records: ScenarioEvidence[] = [];
  const filesA = [{ path: "test-trace.txt", bytes: Buffer.from("scripted PASS A\n") }];
  const filesB = [{ path: "test-trace.txt", bytes: Buffer.from("scripted PASS B\n") }];
  for (const testCase of ["allow", "deny", "required-grant-missing", "durable-review"] as const) {
    const driver = await factory({
      directory: `${directory}/${testCase}`, runId: `fixture-${testCase}`,
      milestoneId: testCase === "allow" ? "outside-review-scope" : "release",
      reviewer, grantArtifactRead: testCase !== "required-grant-missing",
    });
    const record: ScenarioEvidence = { name: testCase, effectKind: driver.effectKind, steps: [], publishedFiles: null };
    const observe = (name: string, code: string | null = null, alreadyApplied?: boolean) => {
      const state = driver.status();
      record.steps.push({ name, state: state.state, code, alreadyApplied, counts: state.counts });
      if (state.counts.catalogPublications !== null) assert.equal(state.counts.catalogPublications, state.counts.commits, name);
      return state;
    };
    const refused = async (name: string, operation: () => Promise<unknown>, code: string) => {
      const before = driver.status().counts;
      let actual: string | undefined;
      try { await operation(); } catch (error) { actual = (error as { code?: string }).code; }
      assert.equal(actual, code, name);
      const after = observe(name, actual!);
      assert.deepEqual(after.counts, before, `${name}: refusal must not commit an effect`);
    };
    try {
      await driver.propose(testCase === "deny" ? [] : filesA);
      let current = observe("proposal");
      if (testCase !== "durable-review") {
        if (testCase === "allow") {
          assert.equal(current.state, "approved");
          assert.equal((await driver.publish(current)).alreadyApplied, false);
          observe("allowed-publication", null, false);
          await driver.restart();
          assert.equal((await driver.publish(current)).alreadyApplied, true);
          observe("replay-after-restart", null, true);
          assert.equal(driver.status().counts.commits, 1);
        } else {
          assert.equal(current.state, "denied");
          await refused("publication-denied", () => driver.publish(current), "E_DENIED");
          assert.equal(driver.status().counts.commits, 0);
        }
      } else {
        assert.equal(current.state, "awaiting_review");
        assert.ok(current.task);
        await refused("publication-before-verdict", () => driver.publish(current), "E_DENIED");
        const initiallyPending = current;
        await driver.restart();
        current = observe("initial-pending-restart");
        record.initialPendingRestart = {
          sameTask: current.task?.taskId === initiallyPending.task!.taskId,
          sameSnapshot: current.snapshotDigest === initiallyPending.snapshotDigest,
          sameAttempt: current.attempt === initiallyPending.attempt,
          stillBlocked: current.state === "awaiting_review" && current.counts.commits === 0,
        };
        assert.ok(Object.values(record.initialPendingRestart).every(Boolean));
        const firstTask = current.task;
        assert.ok(firstTask);
        const reject = reviewer.sign(reviewer.payload(firstTask, {
          verdict: "reject", findings: [{ code: "fixture_reject", severity: "blocking", message: "Scripted rejection, not a model assessment" }],
        }));
        try {
          assert.equal((await driver.submit(reject)).state, "rejected");
        } catch (error) {
          if (options.referencePairingBoundary && (error as { code?: string }).code === "E_UNAUTHORIZED_PEER") {
            observe("signed-rejection-blocked-at-public-pairing-boundary", "E_UNAUTHORIZED_PEER");
            assert.equal(driver.status().state, "awaiting_review");
            assert.equal(driver.status().counts.commits, 0);
            throw new PublicApiBoundaryError([...records, record]);
          }
          throw error;
        }
        observe("signed-rejection");
        await refused("publication-after-rejection", () => driver.publish(current), "E_DENIED");

        current = await driver.propose(filesB);
        observe("new-snapshot");
        assert.notEqual(current.snapshotDigest, firstTask.snapshotDigest);
        await refused("old-digest-approval", () => driver.submit(reviewer.sign(reviewer.payload(firstTask))), "E_STALE_APPROVAL");
        const secondTask = current.task!;
        const oldAttempt = reviewer.sign(reviewer.payload(secondTask));
        current = await driver.propose(filesB); // SAME bytes, new attempt/task.
        observe("same-bytes-new-attempt");
        assert.equal(current.snapshotDigest, secondTask.snapshotDigest);
        assert.equal(current.attempt, secondTask.attempt + 1);
        assert.notEqual(current.task!.taskId, secondTask.taskId);
        await refused("same-digest-old-attempt", () => driver.submit(oldAttempt), "E_STALE_APPROVAL");
        const beforeRestart = current;
        await driver.restart();
        current = observe("restart-while-review-pending");
        record.pendingRestart = {
          sameTask: current.task?.taskId === beforeRestart.task!.taskId,
          sameSnapshot: current.snapshotDigest === beforeRestart.snapshotDigest,
          sameAttempt: current.attempt === beforeRestart.attempt,
          stillBlocked: current.state === "awaiting_review" && current.counts.commits === 0,
        };
        assert.ok(Object.values(record.pendingRestart).every(Boolean));
        await refused("publication-after-pending-restart", () => driver.publish(current), "E_DENIED");

        const payload = (overrides: Partial<ReviewResultPayload> = {}) => reviewer.payload(current.task!, overrides);
        const valid = reviewer.sign(payload());
        const tampered = structuredClone(valid);
        tampered.payload.evidence[0]!.digest = "0".repeat(64); // Signature no longer matches payload.
        await refused("tampered-signed-payload", () => driver.submit(tampered), "E_INVALID_RESULT");
        await refused("missing-evidence", () => driver.submit(reviewer.sign(payload({ evidence: [] }))), "E_INVALID_RESULT");
        await refused("blocking-approve", () => driver.submit(reviewer.sign(payload({
          findings: [{ code: "still_blocking", severity: "blocking", message: "Cannot approve this fixture" }],
        }))), "E_INVALID_RESULT");
        await refused("wrong-snapshot-evidence", () => driver.submit(reviewer.sign(payload({ evidence: [
          { label: "snapshot-digest", digest: "0".repeat(64) }, { label: "test-trace", digest: "1".repeat(64) },
        ] }))), "E_INVALID_RESULT");
        const now = Date.now();
        await refused("expired-result-does-not-close-task", () => driver.submit(reviewer.sign(payload({
          issuedAt: new Date(now - 2_000).toISOString(), expiresAt: new Date(now - 1_000).toISOString(),
        }))), "E_STALE_APPROVAL");
        assert.equal(driver.status().state, "awaiting_review");
        assert.equal((await driver.submit(valid)).state, "approved");
        observe("valid-current-approval");
        await refused("duplicate-review-id", () => driver.submit(valid), "E_DUPLICATE");
        assert.equal((await driver.publish(current)).alreadyApplied, false);
        observe("approved-publication", null, false);
        assert.equal((await driver.publish(current)).alreadyApplied, true);
        observe("publication-replay", null, true);
        await driver.restart();
        assert.equal((await driver.publish(current)).alreadyApplied, true);
        observe("publication-replay-after-restart", null, true);
        await refused("new-review-id-for-closed-task", () => driver.submit(reviewer.sign(payload())), "E_STALE_APPROVAL");
        assert.equal(driver.status().counts.commits, 1);
      }
      record.publishedFiles = driver.publications();
      if (record.publishedFiles) {
        assert.equal(record.publishedFiles.length, testCase === "allow" || testCase === "durable-review" ? 1 : 0);
        if (record.publishedFiles.length) assert.deepEqual(record.publishedFiles[0], [{
          path: "test-trace.txt", base64: Buffer.from(testCase === "allow" ? "scripted PASS A\n" : "scripted PASS B\n").toString("base64"),
        }]);
      }
      records.push(record);
    } finally { await driver.close(); }
  }
  return records;
}
