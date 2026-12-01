import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { compactVerify, importSPKI } from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import { canonicalJson, type ReviewResultPayload, type SignedReviewResult } from "@self/contracts";
import {
  IndependentPublisher,
  type PublisherOptions,
} from "../../../scripts/independent-host/host.js";
import { ephemeralReviewer, FIXTURE_POLICY, FIXTURE_WORKER } from "../../../scripts/independent-host/fixtures.js";
import { unchangedReviewPolicy } from "../../../scripts/independent-host/review-policy.js";
import {
  openIndependentDriver,
  PublicApiBoundaryError,
  runBehavioralScenarios,
  type ScenarioEvidence,
} from "../../../scripts/independent-host/scenarios.js";
import { PinnedEs256Verifier, type PublicReviewerPin } from "../../../scripts/independent-host/verifier.js";
import { freshFixtureDirectory, removeFixtureDirectory } from "../../../scripts/independent-host/temporary-state.js";
import { runCrashScenario } from "../../../scripts/independent-host/crash-scenario.js";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const directories: string[] = [];
const hosts: IndependentPublisher[] = [];
const files = () => [{ path: "test-trace.txt", bytes: Buffer.from("original frozen PASS\n") }];

async function fresh(): Promise<string> {
  const directory = await freshFixtureDirectory();
  directories.push(directory);
  return directory;
}

async function fixture(overrides: Partial<PublisherOptions> = {}, reviewer = ephemeralReviewer()) {
  const directory = await fresh();
  const options: PublisherOptions = {
    databasePath: join(directory, "publisher.db"), runId: "independent-unit", milestoneId: "release",
    worker: FIXTURE_WORKER, policy: unchangedReviewPolicy(FIXTURE_POLICY), allowArtifactRead: true,
    reviewer: reviewer.identity, verifier: reviewer.verifier,
    dispatch: async (task) => ({
      accepted: true, taskId: task.taskId,
      reviewer: { kernelId: reviewer.identity.kernelId, spiffeId: reviewer.identity.spiffeId, role: "reviewer" },
    }),
    ...overrides,
  };
  const host = await IndependentPublisher.open(options);
  hosts.push(host);
  return { host, directory, reviewer, options };
}

async function reopen(host: IndependentPublisher, options: PublisherOptions): Promise<IndependentPublisher> {
  await host.close();
  const resumed = await IndependentPublisher.open({ ...options, policy: unchangedReviewPolicy(FIXTURE_POLICY) });
  hosts.push(resumed);
  return resumed;
}

function expectPendingWithoutEffects(host: IndependentPublisher, taskId: string): void {
  expect(host.status()).toMatchObject({
    runStatus: "blocked", milestone: { state: "awaiting_review" }, reviews: [], counts: { effects: 0, commits: 0 },
  });
  expect(host.status().tasks.at(-1)!.request.taskId).toBe(taskId);
  expect(host.status().tasks.at(-1)!.state).toBe("dispatched");
}

function child(script: string, args: string[] = []) {
  return spawnSync(process.execPath, ["--import", "tsx", script, ...args], {
    cwd: root, encoding: "utf8", maxBuffer: 8 * 1024 * 1024, timeout: 30_000,
    // Do not hand fixture subprocesses provider tokens or the user's Node preloads.
    env: { PATH: process.env.PATH ?? "", TMPDIR: process.env.TMPDIR ?? "", NO_COLOR: "1", TSX_DISABLE_CACHE: "1" },
  });
}

function expectCleanStderr(stderr: string): void {
  const remaining = stderr.split("\n").filter((line) =>
    !/^\(node:\d+\) ExperimentalWarning: SQLite is an experimental feature and might change at any time$/.test(line) &&
    !/^\(Use `node --trace-warnings \.\.\.` to show where the warning was created\)$/.test(line),
  ).join("\n").trim();
  expect(remaining).toBe("");
}

afterEach(async () => {
  for (const host of hosts.splice(0)) await host.close();
  for (const directory of directories.splice(0)) await removeFixtureDirectory(directory);
});

describe("independent host: same unchanged policy, separate mechanism", () => {
  it("IH-01 executes allow/deny/defer, rejection, exact attempts, replay and pending restart with real catalog counts", async () => {
    const records = await runBehavioralScenarios(openIndependentDriver, await fresh(), ephemeralReviewer());
    expect(records.map((record) => record.name)).toEqual(["allow", "deny", "required-grant-missing", "durable-review"]);
    expect(records.map((record) => record.steps.at(-1)!.counts)).toEqual([
      { commits: 1, catalogPublications: 1 }, { commits: 0, catalogPublications: 0 },
      { commits: 0, catalogPublications: 0 }, { commits: 1, catalogPublications: 1 },
    ]);
    const review = records[3]!;
    expect(review.initialPendingRestart).toEqual({ sameTask: true, sameSnapshot: true, sameAttempt: true, stillBlocked: true });
    expect(review.pendingRestart).toEqual(review.initialPendingRestart);
    expect(review.steps.filter((step) => step.code).map((step) => [step.name, step.code])).toEqual([
      ["publication-before-verdict", "E_DENIED"], ["publication-after-rejection", "E_DENIED"],
      ["old-digest-approval", "E_STALE_APPROVAL"], ["same-digest-old-attempt", "E_STALE_APPROVAL"],
      ["publication-after-pending-restart", "E_DENIED"], ["tampered-signed-payload", "E_INVALID_RESULT"],
      ["missing-evidence", "E_INVALID_RESULT"], ["blocking-approve", "E_INVALID_RESULT"],
      ["wrong-snapshot-evidence", "E_INVALID_RESULT"], ["expired-result-does-not-close-task", "E_STALE_APPROVAL"],
      ["duplicate-review-id", "E_DUPLICATE"], ["new-review-id-for-closed-task", "E_STALE_APPROVAL"],
    ]);
    expect(Buffer.from(review.publishedFiles![0]![0]!.base64, "base64").toString()).toBe("scripted PASS B\n");
    expect(review.steps.filter((step) => step.alreadyApplied === false)).toHaveLength(1);
    expect(review.steps.filter((step) => step.alreadyApplied === true)).toHaveLength(2);
  });

  it("IH-02 attempts the same scenarios through only the reference facade and records the public pairing boundary, not false parity", async () => {
    const { openReferenceDriver } = await import("../../../scripts/independent-host/reference-client.js");
    const reviewer = ephemeralReviewer();
    const independent = await runBehavioralScenarios(openIndependentDriver, join(await fresh(), "independent"), reviewer);
    let boundary: PublicApiBoundaryError | undefined;
    try {
      await runBehavioralScenarios(openReferenceDriver, join(await fresh(), "reference"), reviewer, { referencePairingBoundary: true });
    } catch (error) {
      expect(error).toBeInstanceOf(PublicApiBoundaryError);
      boundary = error as PublicApiBoundaryError;
    }
    expect(boundary?.evidence).toMatchObject({
      result: "PARTIAL_PUBLIC_API_BOUNDARY", completedScenarios: ["allow", "deny", "required-grant-missing"],
      expectedWithPairing: "rejected", observedCode: "E_UNAUTHORIZED_PEER",
    });
    const comparable = (record: ScenarioEvidence) => record.steps.map((step) => ({
      name: step.name, state: step.state, code: step.code, alreadyApplied: step.alreadyApplied, commits: step.counts.commits,
    }));
    const reference = boundary!.evidence.records;
    for (let index = 0; index < 3; index++) {
      expect(comparable(reference[index]!)).toEqual(comparable(independent[index]!));
      expect(reference[index]!.publishedFiles).toBeNull();
      expect(reference[index]!.steps.every((step) => step.counts.catalogPublications === null)).toBe(true);
    }
    expect(reference[3]!.initialPendingRestart).toEqual({ sameTask: true, sameSnapshot: true, sameAttempt: true, stillBlocked: true });
    expect(reference[3]!.steps.at(-1)).toMatchObject({ state: "awaiting_review", code: "E_UNAUTHORIZED_PEER", counts: { commits: 0 } });
  });

  it("IH-03 freezes caller bytes before yielding, enforces an explicit commit binding, and ignores extra replay-key fields", async () => {
    const { host, reviewer } = await fixture();
    const input = files();
    const proposal = host.propose(input);
    input[0]!.bytes.fill(0x58); // Mutable caller/workspace changes are not authorized.
    const state = await proposal;
    expect(Buffer.from(host.readSnapshot(state.milestone.snapshotDigest, "test-trace.txt", 100)).toString()).toBe("original frozen PASS\n");
    expect(() => host.readSnapshot(state.milestone.snapshotDigest, "test-trace.txt", 1)).toThrowError(/bound/);
    expect(() => host.readSnapshot("0".repeat(64), "test-trace.txt", 100)).toThrowError(/belong/);
    await host.submitReview(reviewer.sign(reviewer.payload(state.tasks[0]!.request)));
    await expect(host.publish({ ...state.milestone, attempt: state.milestone.attempt + 1 })).rejects.toMatchObject({ code: "E_STALE_APPROVAL" });
    await expect(host.publish({ ...state.milestone, snapshotDigest: "0".repeat(64) })).rejects.toMatchObject({ code: "E_STALE_APPROVAL" });
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
    expect((await host.publish({ ...state.milestone, irrelevant: "first" } as typeof state.milestone)).alreadyApplied).toBe(false);
    expect((await host.publish({ ...host.status().milestone, irrelevant: "different" } as typeof state.milestone)).alreadyApplied).toBe(true);
    expect(host.counts()).toEqual({ effects: 1, commits: 1 });
    expect(Buffer.from(host.publications()[0]!.snapshot.contents[0]!.base64, "base64").toString()).toBe("original frozen PASS\n");
  });

  it.each([
    ["run", { runId: "different-run" }, "E_INVALID_RESULT"],
    ["operation", { milestoneId: "different-operation" }, "E_INVALID_RESULT"],
    ["task", { taskId: "nonexistent-task" }, "E_INVALID_RESULT"],
    ["digest", { snapshotDigest: "0".repeat(64) }, "E_STALE_APPROVAL"],
    ["attempt", { attempt: 9 }, "E_STALE_APPROVAL"],
    ["future issue time", {}, "E_INVALID_RESULT"],
  ] as const)("IH-04 rejects signed but misbound %s with zero publications", async (_label, overrides, code) => {
    const { host, reviewer } = await fixture();
    const pending = await host.propose(files());
    const signed = reviewer.sign(reviewer.payload(pending.tasks[0]!.request, _label === "future issue time" ? {
      issuedAt: new Date(Date.now() + 60_000).toISOString(), expiresAt: new Date(Date.now() + 120_000).toISOString(),
    } : overrides));
    await expect(host.submitReview(signed)).rejects.toMatchObject({ code });
    expect(host.status().milestone.state).toBe("awaiting_review");
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
  });
});

describe("independent approval verification and authority", () => {
  it("IH-05 verifies a checked-in, real ES256 vector with both the independent verifier and jose", async () => {
    const vector = JSON.parse(await readFile(join(root, "scripts/independent-host/signature-fixture.json"), "utf8")) as {
      pin: PublicReviewerPin; signed: SignedReviewResult;
    };
    const verifier = new PinnedEs256Verifier();
    const pin = verifier.pair(vector.pin);
    expect(verifier.verify(vector.signed)).toEqual(pin);
    const verified = await compactVerify(vector.signed.signature.jws, await importSPKI(vector.pin.publicKeyPem, "ES256"), { algorithms: ["ES256"] });
    expect(Buffer.from(verified.payload).toString()).toBe(canonicalJson(vector.signed.payload));
    // The historical timestamps are NOT considered a live host approval here.
    const altered = structuredClone(vector.signed);
    altered.payload.verdict = "reject";
    expect(() => verifier.verify(altered)).toThrowError(/signature or signed payload/);
    const signature = structuredClone(vector.signed);
    const parts = signature.signature.jws.split(".");
    const raw = Buffer.from(parts[2]!, "base64url");
    raw[0] = raw[0]! ^ 1;
    parts[2] = raw.toString("base64url");
    signature.signature.jws = parts.join(".");
    expect(() => verifier.verify(signature)).toThrowError(/signature/);
    // UTF-8 replacement decoding must not equate signed non-JSON bytes with the
    // canonical UTF-8 payload. This negative still has a REAL valid signature.
    const keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const strict = new PinnedEs256Verifier();
    const identity = strict.pair({ ...vector.pin, publicKeyPem: keys.publicKey.export({ type: "spki", format: "pem" }).toString() });
    const payload = structuredClone(vector.signed.payload);
    payload.findings = [{ code: "encoding", severity: "info", message: "\uFFFD" }];
    const text = canonicalJson(payload);
    const [before, after] = text.split("\uFFFD") as [string, string];
    const nonUtf8 = Buffer.concat([Buffer.from(before), Buffer.from([0xff]), Buffer.from(after)]);
    const input = `${Buffer.from(canonicalJson({ alg: "ES256", kid: identity.keyId })).toString("base64url")}.${nonUtf8.toString("base64url")}`;
    const nonJson: SignedReviewResult = {
      payload,
      signature: { alg: "ES256", kid: identity.keyId, jws: `${input}.${sign("sha256", Buffer.from(input), { key: keys.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}` },
    };
    expect(() => strict.verify(nonJson)).toThrowError(/signed payload/);
    verifier.revoke(pin.kernelId);
    expect(() => verifier.verify(vector.signed)).toThrowError(/currently paired/);
  });

  it("IH-06 rejects an actual wrong-key signature, a second paired but unassigned signer, and a false SPIFFE claim", async () => {
    const { host, reviewer } = await fixture();
    const pending = await host.propose(files());
    const task = pending.tasks[0]!.request;
    const imposter = ephemeralReviewer(reviewer.identity.kernelId); // Same identity, different P-256 key.
    await expect(host.submitReview(imposter.sign(reviewer.payload(task)))).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    const other = ephemeralReviewer("another-reviewer");
    reviewer.verifier.pair(other.pin);
    await expect(host.submitReview(other.sign(other.payload(task)))).rejects.toMatchObject({ code: "E_UNAUTHORIZED_PEER" });
    await expect(host.submitReview(reviewer.sign(reviewer.payload(task, {
      reviewer: { kernelId: reviewer.identity.kernelId, spiffeId: "spiffe://independent.test/kernel/false-claim", role: "reviewer" },
    })))).rejects.toMatchObject({ code: "E_UNAUTHORIZED_PEER" });
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it.each([
    ["self", FIXTURE_WORKER.kernelId, ["reviewer"], "E_DENIED"],
    ["worker role", "reviewer-worker-role", ["reviewer", "worker"], "E_UNAUTHORIZED_PEER"],
    ["implementer role", "reviewer-implementer-role", ["reviewer", "implementer"], "E_UNAUTHORIZED_PEER"],
  ] as const)("IH-07 excludes %s from independent approval", async (_label, id, roles, code) => {
    const reviewer = ephemeralReviewer(id, [...roles]);
    const { host } = await fixture({}, reviewer);
    const pending = await host.propose(files());
    expect(pending.tasks[0]!.state).toBe("dispatch_failed");
    await expect(host.submitReview(reviewer.sign(reviewer.payload(pending.tasks[0]!.request)))).rejects.toMatchObject({ code });
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it("IH-08 rechecks revocation and key replacement at the actual publication transaction", async () => {
    for (const replace of [false, true]) {
      const { host, reviewer } = await fixture();
      const pending = await host.propose(files());
      await host.submitReview(reviewer.sign(reviewer.payload(pending.tasks[0]!.request)));
      reviewer.verifier.revoke(reviewer.identity.kernelId);
      if (replace) reviewer.verifier.pair(ephemeralReviewer(reviewer.identity.kernelId).pin);
      await expect(host.publish(pending.milestone)).rejects.toMatchObject({ code: "E_STALE_APPROVAL" });
      expect(host.counts()).toEqual({ effects: 0, commits: 0 });
      expect(host.status().reviews[0]!.consumed).toBe(false);
    }
  });

  it("IH-09 a result which expires after admission cannot authorize a later commit", async () => {
    let clock = Date.now();
    const { host, reviewer } = await fixture({ now: () => clock });
    const pending = await host.propose(files());
    await host.submitReview(reviewer.sign(reviewer.payload(pending.tasks[0]!.request, {
      issuedAt: new Date(clock).toISOString(), expiresAt: new Date(clock + 1_000).toISOString(),
    })));
    clock += 1_001;
    await expect(host.publish(pending.milestone)).rejects.toMatchObject({ code: "E_STALE_APPROVAL" });
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
    expect(host.status().reviews[0]!.consumed).toBe(false);
  });
});

describe("independent persistence and fail-closed boundaries", () => {
  it("IH-10 absent dispatch remains durable; retry uses the same task and cannot itself publish", async () => {
    const { host, reviewer, options } = await fixture({ dispatch: undefined });
    const pending = await host.propose(files());
    expect(pending.tasks[0]).toMatchObject({ state: "dispatch_failed", lastError: "no review dispatcher is installed" });
    await host.close();
    let fail = true;
    const seen: string[] = [];
    const resumed = await IndependentPublisher.open({
      ...options, policy: unchangedReviewPolicy(FIXTURE_POLICY),
      dispatch: async (request) => {
        seen.push(request.taskId);
        if (fail) throw new Error("fixture dispatch fault; not persisted verbatim");
        return { accepted: true, taskId: request.taskId, reviewer: { kernelId: reviewer.identity.kernelId, spiffeId: reviewer.identity.spiffeId, role: "reviewer" } };
      },
    });
    hosts.push(resumed);
    expect(resumed.status().tasks[0]!.request).toEqual(pending.tasks[0]!.request);
    await resumed.retryDispatch();
    expect(resumed.status().tasks[0]!.lastError).toBe("mandatory policy or dispatch failed");
    fail = false;
    await resumed.retryDispatch();
    expect(seen).toEqual([pending.tasks[0]!.request.taskId, pending.tasks[0]!.request.taskId]);
    expect(resumed.status().tasks[0]).toMatchObject({ state: "dispatched" });
    expect(resumed.status().tasks[0]).not.toHaveProperty("lastError");
    expect(resumed.status().milestone.state).toBe("awaiting_review");
    expect(resumed.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it("IH-11 absence of the mandatory policy and missing grants never become implicit allow", async () => {
    const missing = await fixture({ policy: undefined });
    const absent = await missing.host.propose(files());
    expect(absent.milestone).toMatchObject({ state: "denied", errorCode: "E_NOT_ACTIVE" });
    await expect(missing.host.publish(absent.milestone)).rejects.toMatchObject({ code: "E_DENIED" });
    let initialized = 0;
    const policy = unchangedReviewPolicy(FIXTURE_POLICY);
    const original = policy.init;
    policy.init = async (grants) => { initialized++; await original(grants); };
    const noGrant = await fixture({ allowArtifactRead: false, policy });
    const denied = await noGrant.host.propose(files());
    expect(initialized).toBe(0);
    expect(denied.milestone).toMatchObject({ state: "denied", errorCode: "E_CAPABILITY_DENIED" });
    expect(() => noGrant.host.readSnapshot(denied.milestone.snapshotDigest, "test-trace.txt", 100)).toThrowError(/not granted/);
    expect(missing.host.counts()).toEqual({ effects: 0, commits: 0 });
    expect(noGrant.host.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it.each([
    ["scalar", true], ["unknown", { kind: "sometimes" }],
    ["multi-party", { kind: "defer", obligation: { kind: "independent-review", role: "reviewer", count: 2, excludeRoles: ["worker"], evidence: [] } }],
    ["missing worker exclusion", { kind: "defer", obligation: { kind: "independent-review", role: "reviewer", count: 1, excludeRoles: [], evidence: [] } }],
    ["excess expiry", { kind: "defer", obligation: { kind: "independent-review", role: "reviewer", count: 1, excludeRoles: ["worker"], evidence: [], expiresInMs: 3_600_001 } }],
  ])("IH-12 malformed policy result (%s) denies instead of creating authority", async (_label, decision) => {
    const policy = unchangedReviewPolicy(FIXTURE_POLICY);
    policy.evaluate = async () => decision;
    const { host } = await fixture({ policy });
    const state = await host.propose(files());
    expect(state.milestone).toMatchObject({ state: "denied", errorCode: "E_INVALID_RESULT" });
    expect(state.tasks).toHaveLength(0);
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it("IH-13 crashes and timeouts are denials; an aborted native instance is fenced rather than re-invoked", async () => {
    const crashing = unchangedReviewPolicy(FIXTURE_POLICY);
    crashing.evaluate = async () => { throw new Error("fixture-only crash"); };
    const failed = await fixture({ policy: crashing });
    expect((await failed.host.propose(files())).milestone).toMatchObject({ state: "denied", errorCode: "E_PROTOCOL" });
    const hanging = unchangedReviewPolicy(FIXTURE_POLICY);
    hanging.manifest.limits.decisionTimeoutMs = 20;
    let invocations = 0;
    hanging.evaluate = async () => { invocations++; return new Promise(() => undefined); };
    const timedOut = await fixture({ policy: hanging });
    expect((await timedOut.host.propose(files())).milestone).toMatchObject({ state: "denied", errorCode: "E_TIMEOUT" });
    expect((await timedOut.host.propose(files())).milestone).toMatchObject({ state: "denied", errorCode: "E_NOT_ACTIVE" });
    expect(invocations).toBe(1);
    expect(timedOut.host.counts()).toEqual({ effects: 0, commits: 0 });
    expect(failed.host.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it("IH-14 cancellation during policy cannot commit or revive the run", async () => {
    const policy = unchangedReviewPolicy(FIXTURE_POLICY);
    let started!: () => void;
    const entered = new Promise<void>((resolve) => { started = resolve; });
    policy.evaluate = async (_input, signal) => {
      started();
      return new Promise((resolve) => signal.addEventListener("abort", () => resolve({ kind: "allow" }), { once: true }));
    };
    const { host } = await fixture({ policy });
    const proposal = host.propose(files());
    await entered;
    host.cancel();
    const state = await proposal;
    expect(state.runStatus).toBe("cancelled");
    expect(state.milestone).toMatchObject({ state: "denied", errorCode: "E_CANCELLED" });
    await expect(host.publish(state.milestone)).rejects.toMatchObject({ code: "E_CANCELLED" });
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it("IH-15 reopening with changed host/policy bindings is refused, not a way to weaken a pending obligation", async () => {
    const { host, options } = await fixture();
    const pending = await host.propose(files());
    await host.close();
    await expect(IndependentPublisher.open({ ...options, policy: unchangedReviewPolicy({ ...FIXTURE_POLICY, milestones: ["not-release"] }) }))
      .rejects.toMatchObject({ code: "E_UNSUPPORTED_SEMANTICS" });
    const original = await IndependentPublisher.open({ ...options, policy: unchangedReviewPolicy(FIXTURE_POLICY) });
    hosts.push(original);
    expect(original.status().tasks[0]!.request).toEqual(pending.tasks[0]!.request);
    await expect(original.publish(pending.milestone)).rejects.toMatchObject({ code: "E_DENIED" });
    expect(original.counts()).toEqual({ effects: 0, commits: 0 });
  });

  it("IH-16 rolls back the effect, commit and approval consumption together on a pre-commit exception", async () => {
    const { host, reviewer } = await fixture();
    const pending = await host.propose(files());
    await host.submitReview(reviewer.sign(reviewer.payload(pending.tasks[0]!.request)));
    await expect(host.publish(pending.milestone, () => { throw new Error("fixture fault before COMMIT"); })).rejects.toThrowError("fixture fault before COMMIT");
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
    expect(host.status().milestone.state).toBe("approved");
    expect(host.status().reviews[0]!.consumed).toBe(false);
    const replies = await Promise.all(Array.from({ length: 10 }, () => host.publish(pending.milestone)));
    expect(replies.filter((reply) => !reply.alreadyApplied)).toHaveLength(1);
    expect(host.counts()).toEqual({ effects: 1, commits: 1 });
  });

  it("IH-17 survives actual pending/pre-COMMIT/post-COMMIT SIGKILL and replays once after a lost normal reply", async () => {
    const record = await runCrashScenario(join(await fresh(), "crash"), ephemeralReviewer());
    expect(record.termination).toEqual({ pending: "SIGKILL", preCommit: "SIGKILL", postCommit: "SIGKILL", replayed: 0 });
    expect(record.processCount).toBe(4);
    expect(record.pending).toMatchObject({ runStatus: "blocked", milestone: { state: "awaiting_review", attempt: 1 }, counts: { effects: 0, commits: 0 } });
    expect(record.preCommitWriterOnlyCounts).toEqual({ effects: 1, commits: 1 });
    expect(record.recoveredBeforeRetry).toMatchObject({ milestone: { state: "approved", attempt: 1 }, counts: { effects: 0, commits: 0 }, reviews: [{ consumed: false }] });
    expect(record.recoveredBeforeRetry.tasks[0].request.taskId).toBe(record.taskBinding.taskId);
    expect(record.postCommitApplicationWasNew).toBe(true);
    expect(record.normalReplyDeliveredBeforePostCommitCrash).toBe(false);
    expect(record.afterRetry).toMatchObject({ milestone: { state: "advanced" }, counts: { effects: 1, commits: 1 }, reviews: [{ consumed: true }] });
    expect(record.replayReceipt.alreadyApplied).toBe(true);
    expect(record.recoveredAfterPostCommitCrash.counts).toEqual({ effects: 1, commits: 1 });
    expect(record.afterReplay.counts).toEqual({ effects: 1, commits: 1 });
    expect(record.publications).toHaveLength(1);
  }, 30_000);

  it.each([
    ["path traversal", [{ path: "../escape", bytes: Buffer.from("no") }]],
    ["duplicate path", [{ path: "same", bytes: Buffer.from("a") }, { path: "same", bytes: Buffer.from("b") }]],
    ["sparse artifact array", new Array<{ path: string; bytes: Buffer }>(1)],
    ["file byte bound", [{ path: "large", bytes: Buffer.alloc(65_537) }]],
  ])("IH-18 rejects %s before reserving an attempt or touching the catalog", async (_label, input) => {
    const { host } = await fixture();
    expect(() => host.propose(input)).toThrow();
    expect(host.status().milestone).toMatchObject({ state: "empty", attempt: 0 });
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
  });
});

describe("non-implementer audit regressions: JSON persistence and real deadlines", () => {
  it.each(["native", "JSON-roundtrip"])("IH-21 a genuine %s approval remains valid across reopen and publishes exactly once", async (transport) => {
    const setup = await fixture();
    let host = setup.host;
    const pending = await host.propose(files());
    const payload = setup.reviewer.payload(pending.tasks[0]!.request, {
      findings: [{ code: "fixture_info", severity: "info", message: "Dense, non-blocking JSON finding" }],
    });
    // Public canonical JSON intentionally drops optional undefined object fields.
    Object.assign(payload, { metadata: { explicitNull: null, optional: undefined, dense: [null, "fixture"] } });
    const signed = setup.reviewer.sign(payload);
    const delivered = transport === "native" ? signed : JSON.parse(JSON.stringify(signed)) as SignedReviewResult;
    const wire = await compactVerify(signed.signature.jws, await importSPKI(setup.reviewer.pin.publicKeyPem, "ES256"));
    expect(Buffer.from(wire.payload).toString()).toBe(canonicalJson(delivered.payload));
    await host.submitReview(delivered);
    host = await reopen(host, setup.options);
    expect(host.status()).toMatchObject({ milestone: { state: "approved" }, reviews: [{ consumed: false }], counts: { effects: 0, commits: 0 } });
    expect((await host.publish(pending.milestone)).alreadyApplied).toBe(false);
    host = await reopen(host, setup.options);
    expect((await host.publish(pending.milestone)).alreadyApplied).toBe(true);
    expect(host.counts()).toEqual({ effects: 1, commits: 1 });
  });

  it("IH-22 rejects genuine JSON severity-array coercion without consuming the task; a corrected approval survives reopen", async () => {
    const setup = await fixture();
    let host = setup.host;
    const pending = await host.propose(files());
    const base = setup.reviewer.payload(pending.tasks[0]!.request);
    const malformed = structuredClone(base);
    malformed.findings = [{ code: "coercion", severity: ["blocking"], message: "A JSON array is not an enum member" }] as unknown as ReviewResultPayload["findings"];
    const signed = JSON.parse(JSON.stringify(setup.reviewer.sign(malformed))) as SignedReviewResult;
    // The rejection is about the signed JSON type, NOT a bad/forged signature.
    await compactVerify(signed.signature.jws, await importSPKI(setup.reviewer.pin.publicKeyPem, "ES256"));
    await expect(host.submitReview(signed)).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    expectPendingWithoutEffects(host, base.taskId);
    host = await reopen(host, setup.options);
    expectPendingWithoutEffects(host, base.taskId);
    await expect(host.submitReview(signed)).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    const stillBlocking = setup.reviewer.sign({ ...base, findings: [{ code: "blocking", severity: "blocking", message: "A real blocking enum still denies" }] });
    await expect(host.submitReview(stillBlocking)).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    expectPendingWithoutEffects(host, base.taskId);
    // Reuse the rejected delivery's review ID: invalid deliveries were NOT recorded.
    await host.submitReview(setup.reviewer.sign(base));
    host = await reopen(host, setup.options);
    expect((await host.publish(pending.milestone)).alreadyApplied).toBe(false);
    expect(host.counts()).toEqual({ effects: 1, commits: 1 });
  });

  it.each(["findings", "evidence"] as const)("IH-23 sparse %s and its signed JSON null form do not strand a task before corrected approval", async (field) => {
    const setup = await fixture();
    let host = setup.host;
    const pending = await host.propose(files());
    const base = setup.reviewer.payload(pending.tasks[0]!.request);
    const malformed = structuredClone(base);
    if (field === "findings") malformed.findings = new Array(1);
    else malformed.evidence.length += 1; // Keep required labels but add a hole.
    const signed = setup.reviewer.sign(malformed);
    await compactVerify(signed.signature.jws, await importSPKI(setup.reviewer.pin.publicKeyPem, "ES256"));
    for (const delivered of [signed, JSON.parse(JSON.stringify(signed)) as SignedReviewResult]) {
      await expect(host.submitReview(delivered)).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
      expectPendingWithoutEffects(host, base.taskId);
      host = await reopen(host, setup.options);
      expectPendingWithoutEffects(host, base.taskId);
    }
    await host.submitReview(setup.reviewer.sign(base));
    host = await reopen(host, setup.options);
    expect(host.status().reviews).toEqual([{ reviewId: base.reviewId, consumed: false }]);
    expect((await host.publish(pending.milestone)).alreadyApplied).toBe(false);
    expect(host.counts()).toEqual({ effects: 1, commits: 1 });
  });

  it.each(["payload-extra", "finding-extra", "evidence-extra", "signature-extra"])("IH-24 rejects deep sparse native JSON at %s before persistence, permitting a corrected delivery", async (location) => {
    const setup = await fixture();
    let host = setup.host;
    const pending = await host.propose(files());
    const base = setup.reviewer.payload(pending.tasks[0]!.request, {
      findings: [{ code: "info", severity: "info", message: "Only an unknown metadata field will be malformed" }],
    });
    const malformed = structuredClone(base);
    const metadata = { nested: [{ array: new Array(1) }] };
    if (location === "payload-extra") Object.assign(malformed, { metadata });
    if (location === "finding-extra") Object.assign(malformed.findings[0]!, { metadata });
    if (location === "evidence-extra") Object.assign(malformed.evidence[0]!, { metadata });
    const signed = setup.reviewer.sign(malformed);
    if (location === "signature-extra") Object.assign(signed.signature, { metadata });
    expect(() => setup.reviewer.verifier.verify(signed)).toThrowError(/JSON|sparse/);
    await expect(host.submitReview(signed)).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    expectPendingWithoutEffects(host, base.taskId);
    host = await reopen(host, setup.options);
    expectPendingWithoutEffects(host, base.taskId);
    // An explicit JSON null in UNKNOWN metadata is not a sparse array or an
    // authority field. The canonical wire form is well-defined and may verify.
    expect(() => setup.reviewer.verifier.verify(JSON.parse(JSON.stringify(signed)) as SignedReviewResult)).not.toThrow();
    await host.submitReview(setup.reviewer.sign(base));
    host = await reopen(host, setup.options);
    expect((await host.publish(pending.milestone)).alreadyApplied).toBe(false);
    expect(host.counts()).toEqual({ effects: 1, commits: 1 });
  });

  it.each(["sync-return", "microtask-then-sync-return", "sync-throw", "frozen-wall-clock"])("IH-25 a %s past the real deadline denies and fences even before timeout callbacks can run", async (mode) => {
    const policy = unchangedReviewPolicy(FIXTURE_POLICY);
    policy.manifest.limits.decisionTimeoutMs = 25;
    const frozenLogicalClock = Date.now();
    let invocations = 0;
    let signal: AbortSignal | undefined;
    let deadline = 0;
    let returnedAt = 0;
    let timerRan = false;
    let probeTimer: ReturnType<typeof setTimeout> | undefined;
    policy.evaluate = async (_input, callSignal, deadlineMs) => {
      invocations++;
      signal = callSignal;
      deadline = deadlineMs;
      if (mode === "microtask-then-sync-return") await Promise.resolve();
      probeTimer = setTimeout(() => { timerRan = true; }, 0);
      const start = performance.now();
      while (performance.now() - start < 75) { /* Deliberately block the JS thread. */ }
      returnedAt = Date.now();
      if (mode === "sync-throw") throw new Error("late native failure");
      return { kind: "allow" };
    };
    const { host } = await fixture({ policy, now: () => frozenLogicalClock });
    const frozenWall = mode === "frozen-wall-clock" ? vi.spyOn(Date, "now").mockReturnValue(frozenLogicalClock) : undefined;
    try {
      const denied = await host.propose(files());
      if (frozenWall) expect(returnedAt).toBeLessThan(deadline); // Only monotonic elapsed time can catch this overrun.
      else expect(returnedAt).toBeGreaterThanOrEqual(deadline);
      expect(timerRan).toBe(false); // Deterministic microtask/timer race, not a sleep-based timeout test.
      expect(denied.milestone).toMatchObject({ state: "denied", errorCode: "E_TIMEOUT" });
      expect(signal?.aborted).toBe(true);
      await expect(host.publish(denied.milestone)).rejects.toMatchObject({ code: "E_DENIED" });
      expect((await host.propose(files())).milestone).toMatchObject({ state: "denied", errorCode: "E_NOT_ACTIVE" });
      expect(invocations).toBe(1);
      expect(host.counts()).toEqual({ effects: 0, commits: 0 });
    } finally {
      frozenWall?.mockRestore();
      if (probeTimer) clearTimeout(probeTimer);
    }
  });

  it.each(["evidence", "excludeRoles"] as const)("IH-26 sparse policy obligation %s denies before persistence instead of creating an unusable task", async (field) => {
    const policy = unchangedReviewPolicy(FIXTURE_POLICY);
    let malformed = true;
    policy.evaluate = async () => {
      const obligation = { kind: "independent-review", role: "reviewer", count: 1, excludeRoles: ["worker"], evidence: ["snapshot-digest"] };
      if (malformed) obligation[field].length += 1;
      return { kind: "defer", obligation };
    };
    const { host } = await fixture({ policy });
    expect((await host.propose(files())).milestone).toMatchObject({ state: "denied", errorCode: "E_INVALID_RESULT" });
    expect(host.status().tasks).toHaveLength(0);
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
    malformed = false;
    expect((await host.propose(files())).milestone.state).toBe("awaiting_review");
    expect(host.status().tasks).toHaveLength(1);
    expect(host.counts()).toEqual({ effects: 0, commits: 0 });
  });
});

describe("independence and reproducible evidence boundaries", () => {
  it("IH-19 measures zero kernel imports for the core, but the unchanged extension really loads the reference barrel transitively", () => {
    const script = "scripts/independent-host/dependency-probe.mjs";
    const core = child(script, ["--core"]);
    expect(core.status).toBe(0);
    expectCleanStderr(core.stderr);
    expect(JSON.parse(core.stdout).kernelModulesResolved).toEqual([]);
    const integrated = child(script);
    expect(integrated.status).toBe(0);
    expectCleanStderr(integrated.stderr);
    const dependency = JSON.parse(integrated.stdout);
    expect(dependency.kernelModulesResolved).toEqual([
      "packages/kernel/dist/artifacts.js", "packages/kernel/dist/budget.js", "packages/kernel/dist/capabilities.js",
      "packages/kernel/dist/clock.js", "packages/kernel/dist/errors.js", "packages/kernel/dist/gate.js", "packages/kernel/dist/host.js",
      "packages/kernel/dist/index.js", "packages/kernel/dist/kernel.js", "packages/kernel/dist/rpc.js", "packages/kernel/dist/store.js", "packages/kernel/dist/types.js",
    ]);
    expect(dependency.kernelBuiltinImports).toContain("node:sqlite");
  });

  it("IH-20 emits a sanitized runnable report with partial reference comparison and no live model", () => {
    const result = child("scripts/independent-host/demo.ts", ["--compare-reference"]);
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expectCleanStderr(result.stderr);
    const record = JSON.parse(result.stdout);
    expect(record.result).toBe("INDEPENDENT_PASSED_REFERENCE_PARTIAL");
    expect(record.independent).toHaveLength(4);
    expect(record.reference.result).toBe("PARTIAL_PUBLIC_API_BOUNDARY");
    expect(record.transport).toMatchObject({ hostedCalls: 0, models: 0, networkPorts: 0 });
    expect(record.claims).toMatchObject({ independentMechanism: true, fullyKernelDependencyFreeIntegratedProcess: false, independentOrganizationOrResearchSignoff: false, generalContractConformance: false });
    expect(record.provenance.extensionRuntimeEntrySha256).toMatch(/^[a-f0-9]{64}$/);
    for (const path of [root, "/Users/", "/home/", "/var/folders/", "PRIVATE KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"]) {
      expect(result.stdout).not.toContain(path);
    }
  });
});
