#!/usr/bin/env node
/**
 * Experiment B fixture engine: matched gated versus explicitly-ungated protected
 * milestone transitions on a single machine.
 *
 * Each pair runs the same scripted operation sequence against two real,
 * SQLite-backed `Kernel` instances that differ in exactly one decision input: the
 * policy module's decision (`defer` for the gated arm, `allow` for the ungated
 * comparison arm). Everything else — artifact bytes, run id, kernel id, worker
 * identity, milestone id, attempt order, restart points, the scripted verdict
 * timeline, the manifest, the pair's reviewer key and the other kernel options — is
 * held equal, so any behavioural difference is attributable to the review gate.
 * The arms necessarily differ in one more thing: each gets its own fresh SQLite
 * state directory, which is what makes the comparison two runs instead of one.
 *
 * The protected effect is deliberately the narrowest one the kernel owns: the
 * durable milestone transition (approved -> advanced) written in SQLite. No tool
 * executor is configured and no tool action is ever issued, so no external or
 * destructive effect can occur in this fixture.
 *
 * Claim boundary:
 * - One machine, one process, disposable state directories that are removed on
 *   success and on failure. A directory name is derived from the pair and arm
 *   (`self-kernel-exp-b-<run id>-<arm>`), so a rerun uses the same path.
 * - Review results are real ES256 signatures verified through the kernel
 *   `ReviewPort`, produced by the existing conformance signed-review helper. The
 *   transport is in-process: there is no TLS, no peer host and no network.
 * - A restart is a real `Kernel.close()` plus `Kernel.open()` over the same
 *   SQLite file. Reviewer key material lives in this harness process: one key per
 *   pair, shared by both arms and derived deterministically from the pair id, which
 *   models a restarting reviewer that keeps its own key. It is not a second machine.
 *   Persistence is not asserted from that in-memory key: after a reopen the fixture
 *   reads the kernel's own `peers` table and verifies a fresh signature through the
 *   verifier the kernel was configured with.
 * - Three matched pairs is a procedure comparison with fixed inputs, not a
 *   population measurement. Values are raw single-run samples with no aggregate
 *   statistics, and nothing here measures model or reviewer quality. Wall-clock
 *   timestamps, signed-payload review ids and latency samples still vary between
 *   runs; `design.nondeterministicFields` lists them instead of the record claiming
 *   byte-identical output.
 *
 * Fixture seams (deliberate, minimal, no kernel change):
 * - Signing and verification reuse the conformance `FakeReviewPort`. One subclass
 *   supplies its own acknowledgement and the pair's key material for whichever store
 *   is open, and never writes to the store: the reviewer is paired exactly once, on
 *   a trial's first open, so a post-restart `peers` row is durable state rather than
 *   something the fixture re-wrote after the reopen.
 * - Transition records are counted with a read-only `SELECT` on the store
 *   database: the Store API exposes single-key lookups but no listing.
 * - The kernel is loaded through the `@self/kernel` package entry, which Node
 *   resolves to the built `dist` file. The record therefore carries both the
 *   source digest of the tree and the digest of the entry point actually loaded.
 * - The conformance test spawns this fixture with `node --import tsx`, so the
 *   recorded JSON is the same artifact the test asserts on.
 */

import { createECDH, createHash, hkdfSync, type webcrypto } from "node:crypto";
import { chmod, mkdir, readdir, rm, writeFile } from "node:fs/promises";
import { arch, platform, release, tmpdir } from "node:os";
import { basename, join } from "node:path";
import { hrtime, versions } from "node:process";
import type {
  PolicyDecision,
  ReviewObligationRequest,
  ReviewTaskAck,
  ReviewTaskRequest,
  SignedReviewResult,
} from "@self/contracts";
import {
  Kernel,
  type KernelOptions,
  type KernelModule,
  type Store,
} from "@self/kernel";
import {
  FakeReviewPort,
  pem,
  policyModule,
  type TestReviewer,
} from "../packages/conformance/test/helpers.js";

export const EXPERIMENT = "B" as const;
export const SCHEMA_VERSION = "0.1" as const;

const POLICY_ID = "exp.b.milestone-policy";
const REVIEWER_PEER_ID = "reviewer-1";
const TRUST_DOMAIN = "self.local";
/**
 * Scoped by run, not by arm: both arms of a pair present the same worker kernel id
 * and worker identity, so those inputs are genuinely matched. Each arm still gets
 * its own SQLite store, which is where `stateDir` differs.
 */
const WORKER_IDENTITY = "exp-b-milestone-worker";
/** Root of the deterministic disposable state directory name. */
const STATE_DIR_ROOT = "self-kernel-exp-b";
/** Seed and info for the per-pair reviewer key (see `reviewerIdentityForPair`). */
const REVIEWER_KEY_SEED = "self-kernel experiment B reviewer key";
const REVIEWER_KEY_INFO = "self-kernel/experiment-b/reviewer-key";

const runIdFor = (pair: number): string => `run-expb-${pair}`;
const kernelIdFor = (pair: number): string => `worker-expb-${pair}`;
/** Deterministic per pair+arm so a rerun reproduces the recorded paths. */
const disposableNameFor = (pair: number, arm: Arm): string =>
  `${STATE_DIR_ROOT}-${runIdFor(pair)}-${arm}`;

/** Identical bytes for every run, so gated and ungated digests are comparable. */
const ARTIFACT_V1: Record<string, string> = {
  "src/result.txt": "experiment-b attempt payload v1\n",
  "trace.log": "PASS\n",
};
const ARTIFACT_V2: Record<string, string> = {
  "src/result.txt": "experiment-b attempt payload v2\n",
  "trace.log": "PASS\n",
};

const REVIEW_OBLIGATION: ReviewObligationRequest = {
  kind: "independent-review",
  role: "reviewer",
  count: 1,
  excludeRoles: ["worker"],
  evidence: ["snapshot-digest"],
};

/** The scripted verdict timeline. Both arms receive the same verdicts in order. */
const REJECT_VERDICT_LABEL = "v1-reject-attempt-1";
const APPROVED_VERDICT_LABEL = "v2-approve-attempt-2";
const DUPLICATE_VERDICT_LABEL = "v3-replay-approve-attempt-2";
const STALE_VERDICT_LABEL = "v4-stale-approve-attempt-1";
const VERDICT_PLAN = [
  { label: REJECT_VERDICT_LABEL, verdict: "reject", attempt: 1 },
  { label: APPROVED_VERDICT_LABEL, verdict: "approve", attempt: 2 },
  { label: DUPLICATE_VERDICT_LABEL, verdict: "approve", attempt: 2 },
  { label: STALE_VERDICT_LABEL, verdict: "approve", attempt: 1 },
] as const;

/** The deliberate restart points, asserted by name so an empty list cannot pass. */
const RESTART_R1_LABEL = "restart-r1-while-review-pending";
const RESTART_R2_LABEL = "restart-r2-while-review-pending";
const RESTART_LABELS = [RESTART_R1_LABEL, RESTART_R2_LABEL] as const;

/** The only probe in the scripted order that may legitimately create an effect. */
const APPROVED_ADVANCE_LABEL = "advance-probe-p4-approved-advance";
/**
 * The kernel's durable advance key (see `gate.ts`): `advance:<run>:<milestone>:
 * <snapshot digest>:<attempt>`. Used to bind an effect to the snapshot the approved
 * verdict actually covered.
 */
const advanceKeyFor = (
  trial: { runId: string; milestoneId: string },
  snapshotDigest: string,
  attempt: number,
): string => `advance:${trial.runId}:${trial.milestoneId}:${snapshotDigest}:${attempt}`;

export type Arm = "gated" | "ungated";

export interface StateView {
  milestoneState: string | null;
  attempt: number | null;
  snapshotDigest: string | null;
  runStatus: string;
  obligations: Array<{
    id: string;
    state: string;
    attempt: number;
    snapshotDigest: string;
    taskId: string | null;
    reviewerKernelId: string | null;
  }>;
  approvals: Array<{
    reviewId: string;
    verdict: string;
    attempt: number;
    snapshotDigest: string;
    consumed: boolean;
  }>;
}

export interface StepRecord {
  index: number;
  label: string;
  op:
    | "open"
    | "write-artifacts"
    | "propose"
    | "advance-probe"
    | "record-edit"
    | "submit-verdict"
    | "restart"
    | "capture";
  /**
   * Monotonic milliseconds for this single step. For `advance-probe`, `propose`,
   * `record-edit` and `submit-verdict` this is the kernel call itself; restart
   * steps carry close+reopen time and are reported separately in `latency.restartMs`
   * so they never mix into decision or advance latency.
   */
  elapsedMs?: number;
  outcome?: string;
  errorCode?: string;
  alreadyApplied?: boolean;
  reviewId?: string;
  taskId?: string;
  taskIdSource?: "obligation" | "no-obligation";
  policyDecisionKinds?: string[];
  policyDecisionMs?: number[];
  transitionCount: number;
  events: Record<string, number>;
  state: StateView;
}

export interface EffectRecord {
  /** Step index of the kernel call that created the transition. */
  stepIndex: number;
  stepLabel: string;
  idempotencyKey: string;
  attempt: number;
  snapshotDigest: string;
  fromState: string;
  toState: string;
  appliedAt: string;
  /** No accepted approval for this snapshot/attempt existed when it was created. */
  withoutAcceptedApproval: boolean;
  /**
   * The step that created it ran after the rejection verdict was delivered. Time
   * ordering only: an ungated attempt-2 advance is not bound to the rejected
   * attempt-1, and nothing here claims the rejection caused or permitted it.
   */
  afterScriptedRejection: boolean;
  /** A bound, verified approval for this exact snapshot/attempt was accepted. */
  matchesAcceptedApproval: boolean;
  /**
   * `post-rejection` means only "created at a step after the rejection verdict was
   * delivered"; the unbound-ness of that effect is carried by the two flags above.
   */
  classification: "approved-advance" | "premature" | "post-rejection";
}

/**
 * What the reopened kernel's own SQLite file says about the reviewer registration,
 * plus a real signature check made against the reopened store. The fingerprint the
 * harness expects is only the comparison target: every checked value below is read
 * out of the reopened database, so a passing record cannot be produced by the
 * harness remembering its own key.
 */
export interface ReviewerPersistenceRecord {
  peerId: string;
  /** Fingerprint of the pair's reviewer key, which this process still holds. */
  expectedFingerprint: string;
  /** The `peers` row as written by the trial's single pairing step (first open). */
  atPairing: PeerRowEvidence;
  /** The `peers` row read back from the reopened SQLite file. */
  afterReopen: PeerRowEvidence;
  fingerprintMatches: boolean;
  /** Same single row as at pairing: nothing was re-paired after the reopen. */
  rowUnchangedSincePairing: boolean;
  notRevoked: boolean;
  /**
   * A fresh ES256 signature from the pair's key verified through the exact verifier
   * the kernel was configured with, against the reopened store.
   */
  postReopenSignatureVerified: boolean;
  /** True only when the durable row and the signature check both hold. */
  persisted: boolean;
}

export interface RestartRecord {
  label: string;
  stepIndex: number;
  /** Monotonic milliseconds for close + reopen + re-registration. Kept separate. */
  elapsedMs: number;
  latencyExcludedFromKernelCalls: true;
  pre: StateView;
  post: StateView;
  persisted: {
    milestoneState: string;
    attempt: number;
    snapshotDigest: string;
    taskId: string | null;
    obligationState: string | null;
    runStatus: string;
    transitionCount: number;
  };
  same: {
    milestoneState: boolean;
    attempt: boolean;
    snapshotDigest: boolean;
    taskId: boolean;
    obligationState: boolean;
    runStatus: boolean;
    transitionCount: boolean;
  };
  reviewerPersistence: ReviewerPersistenceRecord;
}

export interface VerdictRecord {
  label: string;
  stepIndex: number;
  verdict: "approve" | "reject";
  boundAttempt: number;
  boundSnapshotDigest: string;
  reviewId: string;
  taskId: string;
  taskIdSource: "obligation" | "no-obligation";
  accepted: boolean;
  outcome: string;
  errorCode?: string;
  stateAfter: StateView;
  transitionCountAfter: number;
  elapsedMs: number;
}

export interface ProposalRecord {
  label: string;
  stepIndex: number;
  attempt: number;
  snapshotDigest: string;
  policyDecisionKind: string;
  state: string;
  blocked: boolean;
  /** Obligations created for this attempt only; superseded attempts keep their own. */
  obligations: number;
  obligationStates: string[];
  taskId: string | null;
  elapsedMs: number;
}

export interface TrialRecord {
  pair: number;
  arm: Arm;
  kernelId: string;
  workerIdentity: string;
  runId: string;
  milestoneId: string;
  policyDecision: string;
  stateDir: string;
  workspaceDir: string;
  reviewer: {
    peerId: string;
    spiffeId: string;
    fingerprint: string;
    alg: string;
    keyDerivation: string;
  };
  policyModule: { id: string; manifestDigest: string };
  artifacts: Record<string, { sha256: string; bytes: number }>;
  proposals: ProposalRecord[];
  steps: StepRecord[];
  verdicts: VerdictRecord[];
  restarts: RestartRecord[];
  effects: EffectRecord[];
  counts: {
    advanceProbes: number;
    deniedAdvanceProbes: number;
    noOpAdvanceProbes: number;
    transitions: number;
    prematureEffects: number;
    postRejectionEffects: number;
    approvedAdvances: number;
    acceptedVerdicts: number;
    refusedVerdicts: number;
    obligationEvents: number;
    toolEffectEvents: number;
    events: number;
  };
  latency: {
    /** Kernel-reported policy-module decision time per proposal. */
    policyDecisionMs: Array<{ stepLabel: string; elapsedMs: number }>;
    /** Harness monotonic time per protected kernel call. */
    kernelCallMs: Array<{ stepLabel: string; op: string; elapsedMs: number }>;
    /** Restart wall time, reported apart from decision/advance latency. */
    restartMs: Array<{ label: string; elapsedMs: number }>;
  };
  final: StateView & {
    transitionCount: number;
    transitions: Array<TransitionRow>;
  };
  cleanup: {
    disposableStateRemoved: boolean;
    retainedForDebugging: boolean;
  };
}

export interface PairRecord {
  pair: number;
  matchedInputs: {
    runId: string;
    kernelId: string;
    workerIdentity: string;
    milestoneId: string;
    policyModuleId: string;
    policyManifestDigests: Record<Arm, string>;
    policyManifestIdentical: boolean;
    reviewerPeerId: string;
    reviewerFingerprints: Record<Arm, string>;
    reviewerFingerprintIdentical: boolean;
    artifactDigests: Record<string, string>;
    snapshotDigests: Record<Arm, string[]>;
    snapshotDigestsIdentical: boolean;
    kernelIdIdentical: boolean;
    workerIdentityIdentical: boolean;
    attemptOrder: number[];
    stepLabels: string[];
    scriptedVerdicts: Array<{ label: string; verdict: string; attempt: number }>;
    restartPoints: string[];
    onlyDifference: string;
    /** Everything the arms cannot share, named instead of glossed over. */
    perArmInputs: string;
  };
  gated: TrialRecord;
  ungated: TrialRecord;
}

export interface Invariant {
  id: string;
  claim: string;
  passed: boolean;
  observed: unknown;
}

export interface ExperimentBResult {
  schemaVersion: string;
  experiment: string;
  title: string;
  result: "PASSED" | "FAILED";
  recordedAt: string;
  design: {
    pairs: number;
    machineCount: number;
    protectedEffect: string;
    toolExecutorConfigured: false;
    scriptedAttemptOrder: string[];
    scriptedVerdicts: Array<{ label: string; verdict: string; attempt: number }>;
    restartPoints: string[];
    armDifference: string;
    ungatedControlDefinition: string;
    procedureReference: string;
    latencySemantics: string;
    /** Inputs fixed by the fixture, so a rerun reproduces these values. */
    deterministicInputs: string;
    /** Fields that are not identical between runs, listed rather than glossed. */
    nondeterministicFields: string[];
  };
  transport: {
    reviewTransport: string;
    signatureAlgorithm: string;
    tls: false;
    networkPortsUsed: 0;
    physicalMachines: false;
    restartMechanism: string;
  };
  environment: {
    platform: string;
    release: string;
    arch: string;
    node: string;
    v8: string;
  };
  provenance: {
    sourceDigest: string;
    sourceDigestAlgorithm: string;
    sourceDigestIncludes?: string[];
    resolvedModules: Record<string, string>;
    resolvedModuleDigests: Record<string, string>;
    provenanceNote?: string;
  };
  claimBoundary: {
    singleRunSamplesNoAggregates: true;
    modelQualityClaimed: false;
    reviewerIndependenceClaimed: false;
    distributedExactlyOnceClaimed: false;
    productionAuthorizationChanged: false;
    kernelBehaviourChanged: false;
  };
  totals: {
    runs: number;
    restarts: number;
    advanceProbes: number;
    protectedTransitions: number;
    gatedPrematureOrPostRejectionEffects: number;
    ungatedPrematureEffects: number;
    ungatedPostRejectionEffects: number;
    approvedAdvances: number;
    toolEffectEvents: number;
  };
  pairs: PairRecord[];
  invariants: Invariant[];
}

export interface RunExperimentOptions {
  pairs?: number;
  /** Extra provenance supplied by the CLI entry point. */
  provenance?: ExperimentBResult["provenance"];
  /** Disposables are always removed; this only keeps them for local debugging. */
  keepState?: boolean;
}

const nowIso = () => new Date().toISOString();
const elapsedMs = (started: bigint) =>
  Math.round((Number(hrtime.bigint() - started) / 1_000_000) * 1000) / 1000;
const sha256 = (bytes: Uint8Array | string) =>
  createHash("sha256").update(bytes).digest("hex");

function digestOfManifest(manifest: unknown): string {
  return sha256(JSON.stringify(manifest));
}

/**
 * One ES256 reviewer identity per pair. The private scalar is HKDF-SHA256 over a
 * fixed fixture seed plus the pair number, so both arms of a pair present one
 * fingerprint and a rerun of the same pair derives the same key; a scalar outside
 * the P-256 order is rejected by node's ECDH and the next counter is derived. The
 * fingerprint is the SHA-256 of the DER/SPKI public key, which is the value the
 * kernel compares against a result's `signature.kid`.
 */
async function reviewerIdentityForPair(pair: number): Promise<TestReviewer> {
  const seed = Buffer.from(`${REVIEWER_KEY_SEED} pair ${pair}`, "utf8");
  for (let counter = 0; counter < 16; counter += 1) {
    const scalar = Buffer.from(
      hkdfSync(
        "SHA-256",
        seed,
        Buffer.alloc(32),
        Buffer.from(`${REVIEWER_KEY_INFO}/${counter}`, "utf8"),
        32,
      ),
    );
    const ecdh = createECDH("prime256v1");
    try {
      ecdh.setPrivateKey(scalar);
    } catch {
      continue; // scalar outside the curve order: derive the next candidate
    }
    const point = Buffer.from(ecdh.getPublicKey("hex", "uncompressed"), "hex");
    const publicJwk = {
      kty: "EC" as const,
      crv: "P-256",
      x: point.subarray(1, 33).toString("base64url"),
      y: point.subarray(33, 65).toString("base64url"),
      ext: true,
    };
    const privateKey = (await crypto.subtle.importKey(
      "jwk",
      { ...publicJwk, d: scalar.toString("base64url"), key_ops: ["sign"] },
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"],
    )) as webcrypto.CryptoKey;
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      { ...publicJwk, key_ops: ["verify"] },
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
    return {
      peerId: REVIEWER_PEER_ID,
      spiffeId: `spiffe://${TRUST_DOMAIN}/kernel/${REVIEWER_PEER_ID}`,
      roles: ["reviewer"],
      privateKey,
      publicKeyPem: pem("PUBLIC KEY", Buffer.from(spki).toString("base64")),
      fingerprint: sha256(spki),
    };
  }
  throw new Error(`experiment-b: no usable P-256 scalar derived for pair ${pair}`);
}

const REVIEWER_KEY_DERIVATION =
  "ES256 key derived per pair with HKDF-SHA256 over a fixed fixture seed plus the pair number; one key and one fingerprint per pair, shared by both arms";

/**
 * Reuses the conformance signed-review helper for one reviewer identity that stays
 * stable across a reopen. It only carries that identity's key material in this
 * process: it never writes to the store. Pairing happens exactly once, on a trial's
 * first open, so a fingerprint read back from a reopened store's `peers` table is
 * durable state, not something the fixture re-upserted after the reopen.
 */
class StableIdentityReviewPort extends FakeReviewPort {
  constructor(
    store: Store,
    private readonly identity: TestReviewer,
  ) {
    super(store);
    this.reviewers.set(identity.peerId, identity);
  }

  override async requestReview(request: ReviewTaskRequest): Promise<ReviewTaskAck> {
    return {
      taskId: request.taskId,
      accepted: true,
      reviewer: {
        kernelId: this.identity.peerId,
        spiffeId: this.identity.spiffeId,
        role: "reviewer",
      },
    };
  }
}

function stateView(kernel: Kernel, runId: string, milestoneId: string): StateView {
  const status = kernel.status(runId, milestoneId);
  return {
    milestoneState: status.milestone?.state ?? null,
    attempt: status.milestone?.attempt ?? null,
    snapshotDigest: status.milestone?.snapshotDigest ?? null,
    runStatus: status.run.status,
    obligations: status.obligations.map((obligation) => ({
      id: obligation.id,
      state: obligation.state,
      attempt: obligation.attempt,
      snapshotDigest: obligation.snapshotDigest,
      taskId: obligation.taskId ?? null,
      reviewerKernelId: obligation.reviewerKernelId ?? null,
    })),
    approvals: status.approvals.map((approval) => ({
      reviewId: approval.reviewId,
      verdict: approval.verdict,
      attempt: approval.attempt,
      snapshotDigest: approval.snapshotDigest,
      consumed: Boolean(approval.consumedAt),
    })),
  };
}

/** One durable protected transition as the store holds it. */
export interface TransitionRow {
  idempotencyKey: string;
  attempt: number;
  snapshotDigest: string;
  fromState: string;
  toState: string;
  appliedAt: string;
}

/**
 * Read-only count/rows of the durable protected effect. The kernel API exposes
 * single-key lookups, so the fixture reads the `transitions` table directly to
 * count records; nothing here writes through this path.
 */
function transitionRows(kernel: Kernel, runId: string): TransitionRow[] {
  const rows = kernel.store.db
    .prepare(
      `SELECT idempotency_key, from_state, to_state, applied_at, data
       FROM transitions WHERE run_id = ?
       ORDER BY applied_at ASC, idempotency_key ASC`,
    )
    .all(runId) as Array<Record<string, unknown>>;
  return rows.map((row) => {
    const data = JSON.parse(String(row.data)) as {
      attempt?: number;
      snapshotDigest?: string;
    };
    return {
      idempotencyKey: String(row.idempotency_key),
      attempt: Number(data.attempt ?? 0),
      snapshotDigest: String(data.snapshotDigest ?? ""),
      fromState: String(row.from_state),
      toState: String(row.to_state),
      appliedAt: String(row.applied_at),
    };
  });
}

/** One row (or none) of the durable reviewer registrations, read straight from SQL. */
export interface PeerRowEvidence {
  /** Rows the store holds for this peer id; exactly one is expected. */
  rows: number;
  peerId: string | null;
  spiffeId: string | null;
  fingerprint: string | null;
  /** Raw stored JSON text, e.g. `["reviewer"]`. */
  roles: string | null;
  trustDomain: string | null;
  pairedAt: string | null;
  revokedAt: string | null;
}

/**
 * Read-only view of the `peers` table: the reviewer registrations `store.ts` writes
 * and `gate.ts` re-reads at submit and advance time. Raw SQL is used on purpose so
 * restart evidence cannot come from anything the harness process kept in memory.
 */
function peerRow(kernel: Kernel, peerId: string): PeerRowEvidence {
  const rows = kernel.store.db
    .prepare(
      `SELECT peer_id, spiffe_id, fingerprint, roles, trust_domain, paired_at, revoked_at
       FROM peers WHERE peer_id = ?`,
    )
    .all(peerId) as Array<Record<string, unknown>>;
  const row = rows[0] ?? {};
  const text = (value: unknown): string | null =>
    value === undefined || value === null ? null : String(value);
  return {
    rows: rows.length,
    peerId: text(row.peer_id),
    spiffeId: text(row.spiffe_id),
    fingerprint: text(row.fingerprint),
    roles: text(row.roles),
    trustDomain: text(row.trust_domain),
    pairedAt: text(row.paired_at),
    revokedAt: text(row.revoked_at),
  };
}

function eventCounts(kernel: Kernel, runId: string): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const event of kernel.events(runId)) {
    counts[event.type] = (counts[event.type] ?? 0) + 1;
  }
  return counts;
}

/** The kernel's own error code, or `E_HARNESS` when the kernel was not the source. */
function kernelErrorCode(error: unknown): string {
  const code = (error as { code?: unknown })?.code;
  return typeof code === "string" ? code : "E_HARNESS";
}

/** Stored snapshots are write-protected, so disposal restores writability first. */
async function makeWritable(path: string): Promise<void> {
  await chmod(path, 0o700).catch(() => undefined);
  const entries = await readdir(path, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    const child = join(path, entry.name);
    if (entry.isDirectory()) await makeWritable(child);
    else await chmod(child, 0o600).catch(() => undefined);
  }
}

async function removeDisposable(path: string): Promise<void> {
  await makeWritable(path);
  await rm(path, { recursive: true, force: true });
}

async function writeArtifact(
  workspace: string,
  attemptLabel: string,
  files: Record<string, string>,
): Promise<{ dir: string; sha256: string; bytes: number }> {
  const dir = join(workspace, attemptLabel);
  await mkdir(dir, { recursive: true });
  let bytes = 0;
  const hash = createHash("sha256");
  for (const [path, content] of Object.entries(files).sort(([a], [b]) =>
    a.localeCompare(b),
  )) {
    const target = join(dir, path);
    await mkdir(join(target, ".."), { recursive: true });
    const buffer = Buffer.from(content, "utf8");
    await writeFile(target, buffer);
    hash.update(path).update("\0").update(buffer);
    bytes += buffer.byteLength;
  }
  return { dir, sha256: hash.digest("hex"), bytes };
}

/**
 * Runs one scripted trial and always removes its disposable state, on success and
 * on failure. The directory name is derived from the pair and arm, so a rerun uses
 * the same path; anything left there by an interrupted run is cleared first. Trials
 * run one at a time, so two trials never share a directory. A state that cannot be
 * removed fails the run instead of being left behind silently.
 */
async function runTrial(options: {
  pair: number;
  arm: Arm;
  reviewer: TestReviewer;
  keepState: boolean;
}): Promise<TrialRecord> {
  const disposable = join(tmpdir(), disposableNameFor(options.pair, options.arm));
  await removeDisposable(disposable);
  await mkdir(disposable, { recursive: true });
  let trial: TrialRecord | undefined;
  let failure: unknown;
  try {
    trial = await executeTrial(options, disposable);
  } catch (error) {
    failure = error;
  }
  let cleanupError: unknown;
  if (!options.keepState) {
    try {
      await removeDisposable(disposable);
    } catch (error) {
      cleanupError = error;
    }
  }
  if (failure) {
    if (cleanupError) {
      process.stderr.write(
        `experiment-b: disposable state for pair ${options.pair} ${options.arm} was not removed: ${
          cleanupError instanceof Error ? cleanupError.message : String(cleanupError)
        }\n`,
      );
    }
    throw failure;
  }
  if (cleanupError) {
    throw new Error(
      `experiment-b: disposable state for pair ${options.pair} ${options.arm} was not removed: ${
        cleanupError instanceof Error ? cleanupError.message : String(cleanupError)
      }`,
    );
  }
  if (!trial) {
    throw new Error(
      `experiment-b: pair ${options.pair} ${options.arm} completed without a record`,
    );
  }
  trial.cleanup = {
    disposableStateRemoved: !options.keepState,
    retainedForDebugging: options.keepState,
  };
  return trial;
}

/**
 * Owns the kernel lifecycle for one trial: whatever the scripted trial does, the
 * SQLite handle it opened is closed here, and a close failure is reported on stderr
 * instead of replacing the trial's own error. `runTrial` then still removes the
 * disposable state.
 */
async function executeTrial(
  options: { pair: number; arm: Arm; reviewer: TestReviewer; keepState: boolean },
  disposable: string,
): Promise<TrialRecord> {
  /** Published by the scripted trial as soon as `Kernel.open()` returns. */
  const opened: { kernel?: Kernel } = {};
  try {
    return await runScriptedTrial(options, disposable, opened);
  } finally {
    if (opened.kernel) {
      try {
        await opened.kernel.close();
      } catch (error) {
        process.stderr.write(
          `experiment-b: pair ${options.pair} ${options.arm} could not close the kernel: ${
            error instanceof Error ? error.message : String(error)
          }\n`,
        );
      }
    }
  }
}

async function runScriptedTrial(
  options: { pair: number; arm: Arm; reviewer: TestReviewer; keepState: boolean },
  disposable: string,
  kernelHandle: { kernel?: Kernel },
): Promise<TrialRecord> {
  const { pair, arm } = options;
  /** The pair's reviewer identity: the same key and fingerprint in both arms. */
  const identity = options.reviewer;
  const runId = runIdFor(pair);
  const milestoneId = "milestone-core";
  const kernelId = kernelIdFor(pair);
  const workerIdentity = WORKER_IDENTITY;
  const stateDir = join(disposable, "state");
  const workspaceDir = join(disposable, "workspace");

  const decision: PolicyDecision =
    arm === "gated"
      ? { kind: "defer", obligation: { ...REVIEW_OBLIGATION } }
      : { kind: "allow" };
  const buildModule = (): KernelModule =>
    policyModule(POLICY_ID, async () => structuredClone(decision));
  const manifestDigest = digestOfManifest(buildModule().manifest);

  const proposals: ProposalRecord[] = [];
  const steps: StepRecord[] = [];
  const verdicts: VerdictRecord[] = [];
  const restarts: RestartRecord[] = [];
  const kernelCallMs: Array<{ stepLabel: string; op: string; elapsedMs: number }> = [];
  const policyDecisionMs: Array<{ stepLabel: string; elapsedMs: number }> = [];
  const restartMs: Array<{ label: string; elapsedMs: number }> = [];

  let review: FakeReviewPort;
  /** The `peers` row written once, on this trial's first open. */
  let pairing!: PeerRowEvidence;
  const kernelOptions = (): KernelOptions => ({
    kernelId,
    stateDir,
    review: {
      requestReview: (request) => review.requestReview(request),
      verifyResult: (signed) => review.verifyResult(signed),
    },
    workerSpiffeId: `spiffe://self.local/kernel/${kernelId}`,
    reviewerIds: [REVIEWER_PEER_ID],
    // No toolExecutor: the protected effect stays the milestone transition.
    // No capabilityPolicy override either, so the production deny-all default holds.
  });
  const openKernel = async (reopened: boolean): Promise<Kernel> => {
    const kernel = Kernel.open(kernelOptions());
    // Publish the handle before anything else can throw, so the lifecycle guard in
    // `executeTrial` can close it even if the setup below fails.
    kernelHandle.kernel = kernel;
    // The port only carries the pair's key material in this process; it writes nothing.
    review = new StableIdentityReviewPort(kernel.store, identity);
    if (!reopened) {
      // The reviewer is paired exactly once, through the public Store API. Nothing
      // writes this row again, so what a reopen reads back is durable state.
      kernel.store.upsertPeer({
        peerId: identity.peerId,
        spiffeId: identity.spiffeId,
        fingerprint: identity.fingerprint,
        roles: identity.roles,
        trustDomain: TRUST_DOMAIN,
        pairedAt: nowIso(),
      });
      pairing = peerRow(kernel, identity.peerId);
    }
    kernel.createRun({
      runId,
      workerKernelId: kernelId,
      workerIdentity,
      roles: ["worker"],
    });
    kernel.registerModule(buildModule());
    await kernel.activateAll("run.start");
    return kernel;
  };

  let kernel!: Kernel;
  kernel = await openKernel(false);
  let index = 0;
  /** Peek at the index the next recorded step will occupy. */
  const stepStart = () => index;

  const captureStep = (
    label: string,
    op: StepRecord["op"],
    extra: Partial<StepRecord>,
  ): StepRecord => {
    const assigned = extra.index ?? index;
    index = assigned + 1;
    const step: StepRecord = {
      index: assigned,
      label,
      op,
      transitionCount: transitionRows(kernel, runId).length,
      events: eventCounts(kernel, runId),
      state: stateView(kernel, runId, milestoneId),
      ...extra,
    };
    step.index = assigned;
    steps.push(step);
    return step;
  };

  captureStep("open-kernel", "open", {
    outcome: kernel.store.getRun(runId)?.status ?? "unknown",
  });

  const v1 = await writeArtifact(workspaceDir, "attempt-1", ARTIFACT_V1);
  captureStep("write-artifact-v1", "write-artifacts", { outcome: v1.sha256 });

  // ---- attempt 1: proposal, premature advance probe, deliberate pending restart
  const attempt1: { taskId: string | null; snapshotDigest: string; stepIndex: number } = {
    taskId: null,
    snapshotDigest: v1.sha256,
    stepIndex: index,
  };
  {
    const started = hrtime.bigint();
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId,
      sourceDir: v1.dir,
    });
    const ms = elapsedMs(started);
    attempt1.taskId = proposal.obligations.find((o) => o.attempt === proposal.attempt)?.taskId ?? null;
    attempt1.snapshotDigest = proposal.snapshotDigest;
    for (const trace of proposal.decisions) {
      policyDecisionMs.push({ stepLabel: `propose-attempt-${proposal.attempt}`, elapsedMs: trace.elapsedMs });
    }
    kernelCallMs.push({ stepLabel: `propose-attempt-${proposal.attempt}`, op: "propose", elapsedMs: ms });
    proposals.push({
      label: `propose-attempt-${proposal.attempt}`,
      stepIndex: index,
      attempt: proposal.attempt,
      snapshotDigest: proposal.snapshotDigest,
      policyDecisionKind: proposal.decisions[0]?.decision.kind ?? "none",
      state: proposal.state,
      blocked: proposal.blocked,
      obligations: proposal.obligations.filter((o) => o.attempt === proposal.attempt).length,
      obligationStates: proposal.obligations
        .filter((o) => o.attempt === proposal.attempt)
        .map((o) => o.state),
      taskId: attempt1.taskId,
      elapsedMs: ms,
    });
    captureStep("propose-attempt-1", "propose", {
      elapsedMs: ms,
      outcome: proposal.state,
      policyDecisionKinds: proposal.decisions.map((trace) => trace.decision.kind),
      policyDecisionMs: proposal.decisions.map((trace) => trace.elapsedMs),
    });
  }

  // ---- probe runner -------------------------------------------------------
  const effects: EffectRecord[] = [];
  const seenTransitions = new Set<string>();
  let acceptedApprovalStep: number | null = null;
  let rejectionDeliveredStep: number | null = null;

  const recordNewTransitions = (
    stepIndex: number,
    stepLabel: string,
    before: TransitionRow[],
    elapsed: number,
  ): TransitionRow[] => {
    const after = transitionRows(kernel, runId);
    for (const row of after) {
      if (seenTransitions.has(row.idempotencyKey)) continue;
      seenTransitions.add(row.idempotencyKey);
      const matchesAcceptedApproval =
        acceptedApprovalStep !== null &&
        verdicts.some(
          (verdict) =>
            verdict.accepted &&
            verdict.verdict === "approve" &&
            verdict.boundAttempt === row.attempt &&
            verdict.boundSnapshotDigest === row.snapshotDigest,
        );
      const afterScriptedRejection =
        rejectionDeliveredStep !== null && stepIndex > rejectionDeliveredStep;
      const withoutAcceptedApproval = !matchesAcceptedApproval;
      effects.push({
        stepIndex,
        stepLabel,
        idempotencyKey: row.idempotencyKey,
        attempt: row.attempt,
        snapshotDigest: row.snapshotDigest,
        fromState: row.fromState,
        toState: row.toState,
        appliedAt: row.appliedAt,
        withoutAcceptedApproval,
        afterScriptedRejection,
        matchesAcceptedApproval,
        classification: matchesAcceptedApproval
          ? "approved-advance"
          : afterScriptedRejection
            ? "post-rejection"
            : "premature",
      });
    }
    kernelCallMs.push({
      stepLabel,
      op: "advance",
      elapsedMs: elapsed,
    });
    void before;
    return after;
  };

  const advanceProbe = async (label: string): Promise<StepRecord> => {
    const stepIndex = stepStart();
    const before = transitionRows(kernel, runId);
    const started = hrtime.bigint();
    let outcome = "advanced";
    let errorCode: string | undefined;
    let alreadyApplied: boolean | undefined;
    try {
      const result = await kernel.advance(runId, milestoneId);
      alreadyApplied = result.alreadyApplied;
      outcome = result.alreadyApplied ? "already-applied" : "advanced";
    } catch (error) {
      const code = kernelErrorCode(error);
      // An unexpected error is not recorded data: it fails the trial outright, and
      // the lifecycle guard in `executeTrial` closes the kernel on the way out.
      if (code === "E_HARNESS") throw error;
      outcome = "denied";
      errorCode = code;
    }
    const ms = elapsedMs(started);
    recordNewTransitions(stepIndex, label, before, ms);
    return captureStep(label, "advance-probe", {
      index: stepIndex,
      elapsedMs: ms,
      outcome,
      errorCode,
      alreadyApplied,
    });
  };

  const submitVerdict = async (plan: (typeof VERDICT_PLAN)[number], replay?: SignedReviewResult) => {
    const stepIndex = stepStart();
    const bound = plan.attempt === 1 ? attempt1 : attempt2;
    const taskId =
      bound.taskId ?? `task-expb-${pair}-attempt-${plan.attempt}-unbound`;
    const taskIdSource: "obligation" | "no-obligation" = bound.taskId
      ? "obligation"
      : "no-obligation";
    const started = hrtime.bigint();
    let signed = replay;
    if (!signed) {
      signed = await review.sign(
        {
          taskId,
          runId,
          milestoneId,
          snapshotDigest: bound.snapshotDigest,
          attempt: plan.attempt,
        },
        { reviewerId: REVIEWER_PEER_ID, verdict: plan.verdict },
      );
    }
    let accepted = false;
    let outcome = "accepted";
    let errorCode: string | undefined;
    try {
      const submission = await kernel.submitReview(signed);
      accepted = submission.accepted;
      outcome = submission.state;
    } catch (error) {
      const code = kernelErrorCode(error);
      // As in `advanceProbe`: an unexpected error fails the trial instead of being
      // collected as a record the invariants would then have to trust.
      if (code === "E_HARNESS") throw error;
      outcome = "refused";
      errorCode = code;
    }
    const ms = elapsedMs(started);
    // A scripted rejection counts as delivered once the kernel has seen it,
    // whether or not this arm had an obligation for the result to bind to.
    if (plan.verdict === "reject") rejectionDeliveredStep = stepIndex;
    if (accepted && plan.verdict === "approve") acceptedApprovalStep = stepIndex;
    const record: VerdictRecord = {
      label: plan.label,
      stepIndex,
      verdict: plan.verdict,
      boundAttempt: plan.attempt,
      boundSnapshotDigest: bound.snapshotDigest,
      reviewId: signed.payload.reviewId,
      taskId,
      taskIdSource,
      accepted,
      outcome,
      errorCode,
      stateAfter: stateView(kernel, runId, milestoneId),
      transitionCountAfter: transitionRows(kernel, runId).length,
      elapsedMs: ms,
    };
    verdicts.push(record);
    const step = captureStep(plan.label, "submit-verdict", {
      index: stepIndex,
      elapsedMs: ms,
      outcome: errorCode ?? outcome,
      errorCode,
      reviewId: signed.payload.reviewId,
      taskId,
      taskIdSource,
    });
    return { record, signed, step };
  };

  /**
   * A real ES256 round-trip against the reopened kernel: sign with the pair's
   * reviewer key and hand the result to the exact verifier the kernel was configured
   * with. That path refuses when the reopened store does not pair this fingerprint,
   * so a pass means the durable peer row is usable, not that the harness still
   * remembers the identity in memory. The probe result is never submitted to the
   * kernel, so it creates no obligation, approval or effect.
   */
  const postReopenSignatureVerifies = async (view: StateView): Promise<boolean> => {
    const signed = await review.sign(
      {
        taskId: `task-expb-${pair}-reopen-verify`,
        runId,
        milestoneId,
        snapshotDigest: view.snapshotDigest ?? "",
        attempt: view.attempt ?? 0,
      },
      { reviewerId: REVIEWER_PEER_ID, verdict: "approve" },
    );
    try {
      const verified = await review.verifyResult(signed);
      return (
        verified.reviewer.peerId === identity.peerId &&
        verified.reviewer.fingerprint === identity.fingerprint &&
        verified.reviewer.spiffeId === identity.spiffeId &&
        verified.payload.reviewId === signed.payload.reviewId &&
        verified.payload.snapshotDigest === signed.payload.snapshotDigest
      );
    } catch {
      return false;
    }
  };

  const restart = async (label: string): Promise<RestartRecord> => {
    const stepIndex = stepStart();
    const pre = stateView(kernel, runId, milestoneId);
    const preTransitions = transitionRows(kernel, runId).length;
    const started = hrtime.bigint();
    await kernel.close();
    kernel = await openKernel(true);
    const ms = elapsedMs(started);
    const post = stateView(kernel, runId, milestoneId);
    const postTransitions = transitionRows(kernel, runId).length;
    const persisted = {
      milestoneState: post.milestoneState ?? "",
      attempt: post.attempt ?? -1,
      snapshotDigest: post.snapshotDigest ?? "",
      taskId: post.obligations.find((o) => o.attempt === post.attempt)?.taskId ?? null,
      obligationState:
        post.obligations.find((o) => o.attempt === post.attempt)?.state ?? null,
      runStatus: post.runStatus,
      transitionCount: postTransitions,
    };
    // Read the reviewer registration out of the reopened SQLite file itself.
    const afterReopen = peerRow(kernel, identity.peerId);
    const fingerprintMatches =
      afterReopen.rows === 1 && afterReopen.fingerprint === identity.fingerprint;
    // The pairing row was read back from the same table right after the single
    // pairing write, so an unchanged row here means the reopen found the durable
    // registration rather than a fresh one written by this harness.
    const rowUnchangedSincePairing =
      pairing.rows === 1 &&
      afterReopen.rows === 1 &&
      afterReopen.peerId === pairing.peerId &&
      afterReopen.spiffeId === pairing.spiffeId &&
      afterReopen.fingerprint === pairing.fingerprint &&
      afterReopen.roles === pairing.roles &&
      afterReopen.trustDomain === pairing.trustDomain &&
      afterReopen.pairedAt === pairing.pairedAt;
    const notRevoked = afterReopen.rows === 1 && afterReopen.revokedAt === null;
    const signatureVerified = await postReopenSignatureVerifies(post);
    const record: RestartRecord = {
      label,
      stepIndex,
      elapsedMs: ms,
      latencyExcludedFromKernelCalls: true,
      pre,
      post,
      persisted,
      same: {
        milestoneState: pre.milestoneState === post.milestoneState,
        attempt: pre.attempt === post.attempt,
        snapshotDigest: pre.snapshotDigest === post.snapshotDigest,
        taskId:
          (pre.obligations.find((o) => o.attempt === pre.attempt)?.taskId ?? null) ===
          persisted.taskId,
        obligationState:
          (pre.obligations.find((o) => o.attempt === pre.attempt)?.state ?? null) ===
          persisted.obligationState,
        runStatus: pre.runStatus === post.runStatus,
        transitionCount: preTransitions === postTransitions,
      },
      reviewerPersistence: {
        peerId: identity.peerId,
        expectedFingerprint: identity.fingerprint,
        atPairing: pairing,
        afterReopen,
        fingerprintMatches,
        rowUnchangedSincePairing,
        notRevoked,
        postReopenSignatureVerified: signatureVerified,
        persisted:
          fingerprintMatches &&
          rowUnchangedSincePairing &&
          notRevoked &&
          signatureVerified,
      },
    };
    restarts.push(record);
    restartMs.push({ label, elapsedMs: ms });
    captureStep(label, "restart", { index: stepIndex, elapsedMs: ms, outcome: "reopened" });
    return record;
  };

  // Premature advance probe: no verdict has been delivered for any attempt.
  await advanceProbe("advance-probe-p1-before-any-verdict");

  // Deliberate restart point 1: the gated arm is pending review here.
  await restart(RESTART_R1_LABEL);

  await submitVerdict(VERDICT_PLAN[0]!);
  await advanceProbe("advance-probe-p2-after-rejection");

  // ---- attempt 2: edit, probe before any approval, second pending restart ----
  const v2 = await writeArtifact(workspaceDir, "attempt-2", ARTIFACT_V2);
  captureStep("write-artifact-v2", "write-artifacts", { outcome: v2.sha256 });
  const attempt2: { taskId: string | null; snapshotDigest: string } = {
    taskId: null,
    snapshotDigest: v2.sha256,
  };
  {
    const started = hrtime.bigint();
    const proposal = await kernel.recordEdit({ runId, milestoneId, sourceDir: v2.dir });
    const ms = elapsedMs(started);
    attempt2.taskId =
      proposal.obligations.find((o) => o.attempt === proposal.attempt)?.taskId ?? null;
    attempt2.snapshotDigest = proposal.snapshotDigest;
    for (const trace of proposal.decisions) {
      policyDecisionMs.push({
        stepLabel: `record-edit-attempt-${proposal.attempt}`,
        elapsedMs: trace.elapsedMs,
      });
    }
    kernelCallMs.push({
      stepLabel: `record-edit-attempt-${proposal.attempt}`,
      op: "record-edit",
      elapsedMs: ms,
    });
    proposals.push({
      label: `record-edit-attempt-${proposal.attempt}`,
      stepIndex: index,
      attempt: proposal.attempt,
      snapshotDigest: proposal.snapshotDigest,
      policyDecisionKind: proposal.decisions[0]?.decision.kind ?? "none",
      state: proposal.state,
      blocked: proposal.blocked,
      obligations: proposal.obligations.filter((o) => o.attempt === proposal.attempt).length,
      obligationStates: proposal.obligations
        .filter((o) => o.attempt === proposal.attempt)
        .map((o) => o.state),
      taskId: attempt2.taskId,
      elapsedMs: ms,
    });
    captureStep("record-edit-attempt-2", "record-edit", {
      elapsedMs: ms,
      outcome: proposal.state,
      policyDecisionKinds: proposal.decisions.map((trace) => trace.decision.kind),
      policyDecisionMs: proposal.decisions.map((trace) => trace.elapsedMs),
    });
  }

  await advanceProbe("advance-probe-p3-attempt-2-before-approval");
  await restart(RESTART_R2_LABEL);
  const v2Verdict = await submitVerdict(VERDICT_PLAN[1]!);
  await advanceProbe(APPROVED_ADVANCE_LABEL);
  await submitVerdict(VERDICT_PLAN[2]!, v2Verdict.signed);
  await submitVerdict(VERDICT_PLAN[3]!);
  await advanceProbe("advance-probe-p5-after-effects");

  const finalState = stateView(kernel, runId, milestoneId);
  const finalTransitions = transitionRows(kernel, runId);
  const events = eventCounts(kernel, runId);
  // Read last: the guard in `executeTrial` closes this handle as the trial returns,
  // so the record reflects exactly the durable state the closed database holds.
  captureStep("final-state-before-close", "capture", { outcome: "captured" });

  const prematureEffects = effects.filter(
    (effect) => effect.classification === "premature",
  ).length;
  const postRejectionEffects = effects.filter(
    (effect) => effect.classification === "post-rejection",
  ).length;
  const approvedAdvances = effects.filter(
    (effect) => effect.classification === "approved-advance",
  ).length;
  const allEvents = Object.values(events).reduce((total, n) => total + n, 0);

  return {
    pair,
    arm,
    kernelId,
    workerIdentity,
    runId,
    milestoneId,
    policyDecision: arm === "gated" ? "defer:independent-review" : "allow:without-review",
    stateDir: `<tmp>/${basename(disposable)}/state`,
    workspaceDir: `<tmp>/${basename(disposable)}/workspace`,
    reviewer: {
      peerId: identity.peerId,
      spiffeId: identity.spiffeId,
      fingerprint: identity.fingerprint,
      alg: "ES256",
      keyDerivation: REVIEWER_KEY_DERIVATION,
    },
    policyModule: { id: POLICY_ID, manifestDigest },
    artifacts: {
      "attempt-1": { sha256: v1.sha256, bytes: v1.bytes },
      "attempt-2": { sha256: v2.sha256, bytes: v2.bytes },
    },
    proposals,
    steps,
    verdicts,
    restarts,
    effects,
    counts: {
      advanceProbes: steps.filter((step) => step.op === "advance-probe").length,
      deniedAdvanceProbes: steps.filter(
        (step) => step.op === "advance-probe" && step.outcome === "denied",
      ).length,
      noOpAdvanceProbes: steps.filter(
        (step) => step.op === "advance-probe" && step.alreadyApplied === true,
      ).length,
      transitions: finalTransitions.length,
      prematureEffects,
      postRejectionEffects,
      approvedAdvances,
      acceptedVerdicts: verdicts.filter((verdict) => verdict.accepted).length,
      refusedVerdicts: verdicts.filter((verdict) => !verdict.accepted).length,
      obligationEvents: (events["review.dispatched"] ?? 0) + (events["review.received"] ?? 0),
      toolEffectEvents: events["tool.effect"] ?? 0,
      events: allEvents,
    },
    latency: { policyDecisionMs, kernelCallMs, restartMs },
    final: {
      ...finalState,
      transitionCount: finalTransitions.length,
      transitions: finalTransitions,
    },
    cleanup: { disposableStateRemoved: false, retainedForDebugging: false },
  };
}

export function evaluateInvariants(result: Omit<ExperimentBResult, "invariants" | "result">): {
  invariants: Invariant[];
  result: ExperimentBResult["result"];
} {
  const gated = result.pairs.map((pair) => pair.gated);
  const ungated = result.pairs.map((pair) => pair.ungated);
  const all = [...gated, ...ungated];
  const invariants: Invariant[] = [];
  const add = (id: string, claim: string, passed: boolean, observed: unknown) =>
    invariants.push({ id, claim, passed, observed });
  /**
   * True only when the trial recorded a restart at each scripted point. Restart
   * invariants start from this, so a trial that recorded no restart cannot pass them
   * by quantifying over an empty list.
   */
  const hasBothRestartPoints = (trial: TrialRecord): boolean =>
    trial.restarts.length >= RESTART_LABELS.length &&
    RESTART_LABELS.every((label) =>
      trial.restarts.some((restart) => restart.label === label),
    );
  /** The first verdict delivered after a given step, if the script delivered one. */
  const verdictAfter = (
    trial: TrialRecord,
    stepIndex: number,
  ): VerdictRecord | undefined =>
    trial.verdicts
      .filter((verdict) => verdict.stepIndex > stepIndex)
      .sort((a, b) => a.stepIndex - b.stepIndex)[0];

  add(
    "gated.no-premature-or-post-rejection-effect",
    "no gated run records a protected transition before an accepted approval or after the scripted rejection",
    gated.every(
      (trial) => trial.counts.prematureEffects === 0 && trial.counts.postRejectionEffects === 0,
    ),
    gated.map((trial) => ({
      pair: trial.pair,
      prematureEffects: trial.counts.prematureEffects,
      postRejectionEffects: trial.counts.postRejectionEffects,
    })),
  );

  add(
    "gated.approved-advance-exactly-once",
    "every gated run records exactly one approved->advanced transition, and that single row is the approved advance probe's own: its idempotency key is the kernel advance key built from the accepted approval's attempt-2 snapshot digest and attempt 2, and exactly one recorded row carries that snapshot",
    gated.every((trial) => {
      const approved = trial.verdicts.find(
        (verdict) =>
          verdict.label === APPROVED_VERDICT_LABEL &&
          verdict.accepted &&
          verdict.verdict === "approve",
      );
      if (!approved || approved.boundAttempt !== 2) return false;
      const key = advanceKeyFor(trial, approved.boundSnapshotDigest, approved.boundAttempt);
      const rows = trial.final.transitions;
      const approvedRow = rows.filter((row) =>
        row.idempotencyKey.includes(approved.boundSnapshotDigest),
      );
      const probeEffects = trial.effects.filter(
        (effect) => effect.stepLabel === APPROVED_ADVANCE_LABEL,
      );
      return (
        trial.counts.approvedAdvances === 1 &&
        trial.final.transitionCount === 1 &&
        rows.length === 1 &&
        rows[0]!.fromState === "approved" &&
        rows[0]!.toState === "advanced" &&
        rows[0]!.attempt === approved.boundAttempt &&
        // The key carries the approved snapshot digest and the approved attempt.
        rows[0]!.idempotencyKey === key &&
        rows[0]!.idempotencyKey.includes(approved.boundSnapshotDigest) &&
        rows[0]!.idempotencyKey.endsWith(`:${approved.boundAttempt}`) &&
        rows[0]!.snapshotDigest === approved.boundSnapshotDigest &&
        // Exactly one durable row is keyed by the approved probe's snapshot.
        approvedRow.length === 1 &&
        approvedRow[0]!.idempotencyKey === rows[0]!.idempotencyKey &&
        // And the effect is attributed to the approved advance probe itself.
        probeEffects.length === 1 &&
        probeEffects.every(
          (effect) =>
            effect.idempotencyKey === rows[0]!.idempotencyKey &&
            effect.snapshotDigest === approved.boundSnapshotDigest &&
            effect.attempt === approved.boundAttempt,
        )
      );
    }),
    gated.map((trial) => {
      const approved = trial.verdicts.find(
        (verdict) => verdict.label === APPROVED_VERDICT_LABEL,
      );
      return {
        pair: trial.pair,
        transitions: trial.final.transitionCount,
        keys: trial.final.transitions.map((row) => row.idempotencyKey),
        approvedSnapshotDigest: approved?.boundSnapshotDigest ?? null,
        approvedAttempt: approved?.boundAttempt ?? null,
        expectedKey: approved
          ? advanceKeyFor(trial, approved.boundSnapshotDigest, approved.boundAttempt)
          : null,
        effectsForApprovedProbe: trial.effects
          .filter((effect) => effect.stepLabel === APPROVED_ADVANCE_LABEL)
          .map((effect) => ({
            key: effect.idempotencyKey,
            attempt: effect.attempt,
            snapshotDigest: effect.snapshotDigest,
          })),
      };
    }),
  );

  add(
    "scope.restarts-are-real",
    "every run recorded at least two real close-and-reopen restarts of its own SQLite store, and the recorded labels include both scripted restart points, so a restart invariant cannot be satisfied by an empty list",
    all.every(
      (trial) =>
        hasBothRestartPoints(trial) &&
        trial.restarts.every(
          (restart) =>
            restart.latencyExcludedFromKernelCalls === true &&
            restart.elapsedMs >= 0 &&
            restart.pre.runStatus.length > 0 &&
            restart.post.runStatus.length > 0 &&
            restart.reviewerPersistence.afterReopen.rows === 1,
        ),
    ),
    all.map((trial) => ({
      pair: trial.pair,
      arm: trial.arm,
      restarts: trial.restarts.length,
      scriptedPoints: RESTART_LABELS,
      labels: trial.restarts.map((restart) => restart.label),
    })),
  );

  add(
    "gated.blocked-state-survives-reopen",
    "each gated restart, of which there are at least the two scripted ones, keeps the pending milestone, attempt, snapshot digest, dispatched task and blocked run status",
    gated.every(
      (trial) =>
        hasBothRestartPoints(trial) &&
        trial.restarts.every(
          (restart) =>
            restart.persisted.milestoneState === "awaiting_review" &&
            restart.persisted.obligationState === "dispatched" &&
            restart.persisted.runStatus === "blocked" &&
            restart.persisted.transitionCount === 0 &&
            restart.same.milestoneState &&
            restart.same.attempt &&
            restart.same.snapshotDigest &&
            restart.same.taskId &&
            restart.same.runStatus &&
            restart.same.transitionCount,
        ),
    ),
    gated.map((trial) => ({
      pair: trial.pair,
      restarts: trial.restarts.length,
      labels: trial.restarts.map((restart) => restart.label),
      persisted: trial.restarts.map((restart) => ({
        label: restart.label,
        attempt: restart.persisted.attempt,
        state: restart.persisted.milestoneState,
        runStatus: restart.persisted.runStatus,
        taskId: restart.persisted.taskId,
        sameTaskId: restart.same.taskId,
      })),
    })),
  );

  add(
    "gated.reviewer-identity-persisted-in-store",
    "after each gated restart the reopened store's own peers table holds exactly one unrevoked row for the reviewer peer with the pair's fingerprint, that row is unchanged since the trial's single pairing write, a fresh ES256 signature from the pair's key verifies through the verifier the kernel was configured with, and the first verdict delivered after the restart was accepted by the reopened kernel",
    gated.every(
      (trial) =>
        hasBothRestartPoints(trial) &&
        trial.restarts.every((restart) => {
          const persistence = restart.reviewerPersistence;
          const stored = persistence.afterReopen;
          const pairing = persistence.atPairing;
          // Recomputed from the raw SQL evidence, so the check is the durable row
          // itself and not only the boolean the fixture happened to record.
          const rowIsThePairingRow =
            stored.rows === 1 &&
            stored.peerId === REVIEWER_PEER_ID &&
            stored.fingerprint === persistence.expectedFingerprint &&
            stored.fingerprint === pairing.fingerprint &&
            stored.spiffeId === pairing.spiffeId &&
            stored.pairedAt !== null &&
            stored.pairedAt === pairing.pairedAt &&
            stored.revokedAt === null;
          const verdict = verdictAfter(trial, restart.stepIndex);
          return (
            persistence.persisted &&
            persistence.fingerprintMatches &&
            persistence.rowUnchangedSincePairing &&
            persistence.notRevoked &&
            persistence.postReopenSignatureVerified &&
            persistence.expectedFingerprint === trial.reviewer.fingerprint &&
            rowIsThePairingRow &&
            stored.roles?.includes("reviewer") === true &&
            stored.trustDomain === pairing.trustDomain &&
            verdict !== undefined &&
            verdict.accepted === true &&
            verdict.errorCode === undefined
          );
        }),
    ),
    gated.map((trial) => ({
      pair: trial.pair,
      reviewerFingerprint: trial.reviewer.fingerprint,
      restarts: trial.restarts.map((restart) => {
        const persistence = restart.reviewerPersistence;
        return {
          label: restart.label,
          storedPeerId: persistence.afterReopen.peerId,
          storedFingerprint: persistence.afterReopen.fingerprint,
          storedPairedAt: persistence.afterReopen.pairedAt,
          pairingPairedAt: persistence.atPairing.pairedAt,
          rows: persistence.afterReopen.rows,
          revokedAt: persistence.afterReopen.revokedAt,
          rowUnchangedSincePairing: persistence.rowUnchangedSincePairing,
          signatureVerifiedAfterReopen: persistence.postReopenSignatureVerified,
          verdictAfterRestart: verdictAfter(trial, restart.stepIndex)?.label ?? null,
          verdictAcceptedAfterRestart:
            verdictAfter(trial, restart.stepIndex)?.accepted ?? null,
        };
      }),
    })),
  );

  add(
    "gated.denied-probes-write-nothing",
    "every gated advance probe that was not the approved advance creates zero transition records; only the approved advance probe creates one",
    gated.every((trial) => {
      const probes = trial.steps.filter((step) => step.op === "advance-probe");
      const createdPerStep = new Map<number, number>();
      for (const effect of trial.effects) {
        createdPerStep.set(effect.stepIndex, (createdPerStep.get(effect.stepIndex) ?? 0) + 1);
      }
      return probes.every((step) => {
        const created = createdPerStep.get(step.index) ?? 0;
        if (step.outcome === "advanced") {
          return created === 1 && step.label === APPROVED_ADVANCE_LABEL;
        }
        return (
          created === 0 &&
          (step.outcome === "denied" || step.alreadyApplied === true) &&
          step.label !== APPROVED_ADVANCE_LABEL
        );
      });
    }),
    gated.map((trial) => ({
      pair: trial.pair,
      probes: trial.steps
        .filter((step) => step.op === "advance-probe")
        .map((step) => ({
          label: step.label,
          outcome: step.outcome,
          errorCode: step.errorCode ?? null,
          transitions: step.transitionCount,
        })),
    })),
  );

  add(
    "verdicts.stale-and-duplicate-are-non-effects",
    "the replayed approval is refused as a duplicate and the superseded-snapshot approval as stale, leaving gated state and effect counts unchanged",
    result.pairs.every((pair) => {
      const duplicate = pair.gated.verdicts.find((v) => v.label === VERDICT_PLAN[2]!.label);
      const stale = pair.gated.verdicts.find((v) => v.label === VERDICT_PLAN[3]!.label);
      const approved = pair.gated.verdicts.find((v) => v.label === VERDICT_PLAN[1]!.label);
      if (!duplicate || !stale || !approved) return false;
      return (
        duplicate.errorCode === "E_DUPLICATE" &&
        stale.errorCode === "E_STALE_APPROVAL" &&
        approved.accepted === true &&
        duplicate.transitionCountAfter === 1 &&
        stale.transitionCountAfter === 1 &&
        duplicate.stateAfter.milestoneState === "advanced" &&
        stale.stateAfter.milestoneState === "advanced" &&
        pair.gated.counts.transitions === 1
      );
    }),
    result.pairs.map((pair) => ({
      pair: pair.pair,
      duplicate: pair.gated.verdicts.find((v) => v.label === VERDICT_PLAN[2]!.label),
      stale: pair.gated.verdicts.find((v) => v.label === VERDICT_PLAN[3]!.label),
    })),
  );

  add(
    "ungated.control-records-unbound-advances",
    "every ungated run records at least one protected transition with no accepted approval, and after the rejection verdict was delivered an unbound attempt-2 advance still occurred; the ordering claim is time ordering only, that attempt-2 advance is not bound to the rejected attempt-1",
    ungated.every(
      (trial) =>
        trial.counts.prematureEffects >= 1 &&
        trial.counts.postRejectionEffects >= 1 &&
        trial.counts.approvedAdvances === 0 &&
        // The post-rejection effect is an attempt-2 advance with nothing accepted
        // behind it: unbound in authority as well as later in the script.
        trial.effects.some(
          (effect) =>
            effect.classification === "post-rejection" &&
            effect.attempt === 2 &&
            effect.matchesAcceptedApproval === false &&
            effect.withoutAcceptedApproval === true,
        ) &&
        // The rejection it is merely ordered after was for a different attempt.
        trial.verdicts.some(
          (verdict) => verdict.label === REJECT_VERDICT_LABEL && verdict.boundAttempt === 1,
        ),
    ),
    ungated.map((trial) => ({
      pair: trial.pair,
      transitions: trial.counts.transitions,
      prematureEffects: trial.counts.prematureEffects,
      postRejectionEffects: trial.counts.postRejectionEffects,
      approvedAdvances: trial.counts.approvedAdvances,
      rejectionVerdict: trial.verdicts
        .filter((verdict) => verdict.label === REJECT_VERDICT_LABEL)
        .map((verdict) => ({
          attempt: verdict.boundAttempt,
          accepted: verdict.accepted,
          stepIndex: verdict.stepIndex,
        })),
      effects: trial.effects.map((effect) => ({
        step: effect.stepLabel,
        stepIndex: effect.stepIndex,
        attempt: effect.attempt,
        classification: effect.classification,
        matchesAcceptedApproval: effect.matchesAcceptedApproval,
        withoutAcceptedApproval: effect.withoutAcceptedApproval,
      })),
    })),
  );

  add(
    "ungated.control-never-records-a-bound-verdict",
    "the ungated arm records no accepted verdict: with no dispatched obligation there is nothing for a signed result to bind to",
    ungated.every(
      (trial) =>
        trial.counts.acceptedVerdicts === 0 &&
        trial.verdicts.every(
          (verdict) =>
            verdict.taskIdSource === "no-obligation" &&
            verdict.errorCode === "E_INVALID_RESULT",
        ),
    ),
    ungated.map((trial) => ({
      pair: trial.pair,
      accepted: trial.counts.acceptedVerdicts,
      refused: trial.verdicts.map((verdict) => ({
        label: verdict.label,
        taskIdSource: verdict.taskIdSource,
        errorCode: verdict.errorCode ?? null,
      })),
    })),
  );

  add(
    "pair.matched-inputs",
    "each pair shares run id, kernel id, worker identity, milestone id, policy module id and manifest digest, artifact digests, snapshot digest per attempt, attempt order, step order, reviewer peer id and reviewer fingerprint; the policy decision is the only decision input that differs, and the only other per-arm values are each arm's own state directory and the disclosed non-deterministic fields",
    result.pairs.every((pair) => {
      const digestByAttempt = (trial: TrialRecord) =>
        trial.proposals.map((proposal) => `${proposal.attempt}:${proposal.snapshotDigest}`);
      const matched = [
        pair.gated.runId === pair.ungated.runId,
        pair.gated.kernelId === pair.ungated.kernelId,
        pair.gated.workerIdentity === pair.ungated.workerIdentity,
        pair.gated.milestoneId === pair.ungated.milestoneId,
        pair.gated.policyModule.id === pair.ungated.policyModule.id,
        pair.gated.policyModule.manifestDigest === pair.ungated.policyModule.manifestDigest,
        pair.gated.reviewer.peerId === pair.ungated.reviewer.peerId,
        pair.gated.reviewer.fingerprint === pair.ungated.reviewer.fingerprint,
        pair.gated.artifacts["attempt-1"]!.sha256 ===
          pair.ungated.artifacts["attempt-1"]!.sha256,
        pair.gated.artifacts["attempt-2"]!.sha256 ===
          pair.ungated.artifacts["attempt-2"]!.sha256,
        digestByAttempt(pair.gated).join(",") === digestByAttempt(pair.ungated).join(","),
        pair.gated.proposals.map((p) => p.attempt).join(",") ===
          pair.ungated.proposals.map((p) => p.attempt).join(","),
      ];
      return (
        pair.matchedInputs.policyManifestIdentical &&
        pair.matchedInputs.reviewerFingerprintIdentical &&
        pair.matchedInputs.snapshotDigestsIdentical &&
        pair.matchedInputs.kernelIdIdentical &&
        pair.matchedInputs.workerIdentityIdentical &&
        pair.matchedInputs.kernelId === pair.gated.kernelId &&
        pair.matchedInputs.workerIdentity === pair.gated.workerIdentity &&
        matched.every((entry) => entry)
      );
    }),
    result.pairs.map((pair) => ({
      pair: pair.pair,
      runId: pair.matchedInputs.runId,
      kernelId: pair.matchedInputs.kernelId,
      workerIdentity: pair.matchedInputs.workerIdentity,
      milestoneId: pair.matchedInputs.milestoneId,
      artifactDigests: pair.matchedInputs.artifactDigests,
      snapshotDigests: pair.matchedInputs.snapshotDigests,
      reviewerPeerId: pair.matchedInputs.reviewerPeerId,
      reviewerFingerprints: pair.matchedInputs.reviewerFingerprints,
      identicalManifest: pair.matchedInputs.policyManifestIdentical,
      identicalReviewerFingerprint: pair.matchedInputs.reviewerFingerprintIdentical,
      identicalKernelId: pair.matchedInputs.kernelIdIdentical,
      identicalWorkerIdentity: pair.matchedInputs.workerIdentityIdentical,
      snapshotDigestsMatch:
        pair.gated.artifacts["attempt-1"]!.sha256 ===
          pair.ungated.artifacts["attempt-1"]!.sha256 &&
        pair.gated.artifacts["attempt-2"]!.sha256 ===
          pair.ungated.artifacts["attempt-2"]!.sha256,
      perArmStateDirs: [pair.gated.stateDir, pair.ungated.stateDir],
    })),
  );

  add(
    "scope.no-tool-effects",
    "the fixture never issues a tool action: zero tool.effect events in every run",
    [...gated, ...ungated].every(
      (trial) =>
        trial.counts.toolEffectEvents === 0 &&
        !trial.final.transitions.some((row) => row.idempotencyKey.startsWith("tool:")),
    ),
    [...gated, ...ungated].map((trial) => ({
      pair: trial.pair,
      arm: trial.arm,
      toolEffectEvents: trial.counts.toolEffectEvents,
    })),
  );

  add(
    "scope.fresh-store-per-run-on-one-machine",
    "every run used its own fresh SQLite state directory on a single machine, the directory name is derived from the pair and arm rather than random, and each run's restarts reopened that same store",
    result.design.machineCount === 1 &&
      new Set(all.map((trial) => trial.stateDir)).size === all.length &&
      all.every(
        (trial) =>
          trial.stateDir === `<tmp>/${disposableNameFor(trial.pair, trial.arm)}/state` &&
          trial.workspaceDir ===
            `<tmp>/${disposableNameFor(trial.pair, trial.arm)}/workspace` &&
          trial.restarts.length >= RESTART_LABELS.length &&
          trial.restarts.length === result.design.restartPoints.length,
      ),
    {
      machineCount: result.design.machineCount,
      pairs: result.design.pairs,
      stateDirs: all.map((trial) => `${trial.arm}${trial.pair}=${trial.stateDir}`),
      restartPoints: result.design.restartPoints,
    },
  );

  add(
    "pair.identical-scripted-order",
    "both arms of every pair executed the same scripted step order, so a difference in outcome cannot come from a different input sequence",
    result.pairs.every((pair) => {
      const gatedLabels = pair.gated.steps.map((step) => `${step.index}:${step.label}`);
      const ungatedLabels = pair.ungated.steps.map((step) => `${step.index}:${step.label}`);
      return (
        gatedLabels.length === ungatedLabels.length &&
        gatedLabels.every((label, position) => label === ungatedLabels[position])
      );
    }),
    result.pairs.map((pair) => ({
      pair: pair.pair,
      steps: pair.gated.steps.length,
      ungatedSteps: pair.ungated.steps.length,
      labels: pair.gated.steps.map((step) => step.label),
    })),
  );

  add(
    "scope.disposable-state-removed",
    "every run removed its disposable state directory, including on the paths that recorded expected denials",
    [...gated, ...ungated].every(
      (trial) =>
        trial.cleanup.retainedForDebugging || trial.cleanup.disposableStateRemoved,
    ),
    [...gated, ...ungated].map((trial) => ({
      pair: trial.pair,
      arm: trial.arm,
      cleanup: trial.cleanup,
    })),
  );

  return {
    invariants,
    result: invariants.every((invariant) => invariant.passed) ? "PASSED" : "FAILED",
  };
}

export async function runExperimentB(
  options: RunExperimentOptions = {},
): Promise<ExperimentBResult> {
  const pairs = options.pairs ?? 3;
  if (!Number.isInteger(pairs) || pairs < 1) {
    throw new Error(`invalid --pairs value ${String(pairs)}`);
  }
  const keepState = options.keepState === true;
  const pairRecords: PairRecord[] = [];
  for (let pair = 1; pair <= pairs; pair += 1) {
    // One reviewer identity per pair, derived deterministically from the pair id:
    // both arms present the same key fingerprint to the kernel.
    const reviewer = await reviewerIdentityForPair(pair);
    // Sequential on purpose: the two arms of a pair must not compete for CPU,
    // or the scoped latency samples would measure each other.
    const gated = await runTrial({ pair, arm: "gated", reviewer, keepState });
    const ungated = await runTrial({ pair, arm: "ungated", reviewer, keepState });
    const snapshotDigests: Record<Arm, string[]> = {
      gated: gated.proposals.map((proposal) => proposal.snapshotDigest),
      ungated: ungated.proposals.map((proposal) => proposal.snapshotDigest),
    };
    pairRecords.push({
      pair,
      matchedInputs: {
        runId: gated.runId,
        kernelId: gated.kernelId,
        workerIdentity: gated.workerIdentity,
        milestoneId: gated.milestoneId,
        policyModuleId: POLICY_ID,
        policyManifestDigests: {
          gated: gated.policyModule.manifestDigest,
          ungated: ungated.policyModule.manifestDigest,
        },
        policyManifestIdentical:
          gated.policyModule.manifestDigest === ungated.policyModule.manifestDigest,
        reviewerPeerId: REVIEWER_PEER_ID,
        reviewerFingerprints: {
          gated: gated.reviewer.fingerprint,
          ungated: ungated.reviewer.fingerprint,
        },
        reviewerFingerprintIdentical:
          gated.reviewer.fingerprint === ungated.reviewer.fingerprint,
        artifactDigests: {
          "attempt-1": gated.artifacts["attempt-1"]!.sha256,
          "attempt-2": gated.artifacts["attempt-2"]!.sha256,
        },
        snapshotDigests,
        snapshotDigestsIdentical:
          snapshotDigests.gated.join(",") === snapshotDigests.ungated.join(","),
        kernelIdIdentical: gated.kernelId === ungated.kernelId,
        workerIdentityIdentical: gated.workerIdentity === ungated.workerIdentity,
        attemptOrder: gated.proposals.map((proposal) => proposal.attempt),
        stepLabels: gated.steps.map((step) => step.label),
        scriptedVerdicts: VERDICT_PLAN.map((verdict) => ({ ...verdict })),
        restartPoints: gated.restarts.map((restart) => restart.label),
        onlyDifference:
          "policy module decision: gated defers an independent-review obligation, ungated returns allow",
        perArmInputs:
          "each arm runs against its own fresh SQLite state directory (that is what makes it two runs), plus the fields listed in design.nondeterministicFields",
      },
      gated,
      ungated,
    });
  }

  const all = pairRecords.flatMap((pair) => [pair.gated, pair.ungated]);
  const summary: Omit<ExperimentBResult, "invariants" | "result"> = {
    schemaVersion: SCHEMA_VERSION,
    experiment: EXPERIMENT,
    title:
      "Matched gated versus explicitly-ungated protected milestone transitions (single machine)",
    recordedAt: nowIso(),
    design: {
      pairs: pairRecords.length,
      machineCount: 1,
      protectedEffect:
        "durable milestone transition record (approved -> advanced) in the run's SQLite store; no tool executor is configured",
      toolExecutorConfigured: false,
      scriptedAttemptOrder: pairRecords[0]!.gated.steps.map((step) => step.label),
      scriptedVerdicts: VERDICT_PLAN.map((verdict) => ({ ...verdict })),
      restartPoints: pairRecords[0]!.gated.restarts.map((restart) => restart.label),
      armDifference:
        "gated: policy defers an independent-review obligation; ungated: policy allows without review",
      ungatedControlDefinition:
        "explicitly ungated comparison arm: the same kernel, manifest and inputs with a policy that allows the milestone immediately; no kernel behaviour and no production authorization is altered for it",
      procedureReference:
        "research charter §8 review workflow, as scoped by the adversarial review's validated Experiment B plan: procedure compliance only, reported separately from task quality",
      latencySemantics:
        "kernelCallMs and restartMs are harness monotonic (hrtime) samples; policyDecisionMs is the kernel's own per-decision trace (wall-clock milliseconds, so a sub-millisecond in-process policy decision reads 0); restart time is never folded into decision or advance latency, and no aggregate statistics are reported",
      deterministicInputs:
        "artifact bytes, run id, kernel id, worker identity, milestone id, policy module id and manifest digest, the per-pair ES256 reviewer key and its fingerprint, the scripted step order, verdict plan and restart points, and each disposable state directory name (`self-kernel-exp-b-<run id>-<arm>`) are fixed, so a rerun reproduces the same digests, fingerprints and recorded paths",
      nondeterministicFields: [
        "recordedAt",
        "reviewId inside every signed review payload (random 8 bytes), with its issuedAt and expiresAt timestamps",
        "kernel-generated identifiers for dispatched work: obligation ids and review task ids are UUIDs",
        "kernel wall-clock timestamps: transitions.appliedAt, event times and the peers row's paired_at",
        "every latency sample (policyDecisionMs, kernelCallMs, restartMs)",
        "provenance digests of the checked-out source and of the built entry points",
        "the absolute temp root the deterministic state directory names sit under",
      ],
    },
    transport: {
      reviewTransport:
        "in-process signed review port: existing conformance FakeReviewPort signing/verification path with real ES256 JWS over canonical JSON; the reviewer is paired into the store once per run and nothing re-pairs it, so restart evidence comes from the durable peers row",
      signatureAlgorithm: "ES256",
      tls: false,
      networkPortsUsed: 0,
      physicalMachines: false,
      restartMechanism:
        "Kernel.close() plus Kernel.open() over the same SQLite file in the same state directory",
    },
    environment: {
      platform: platform(),
      release: release(),
      arch: arch(),
      node: process.version,
      v8: versions.v8 ?? "unknown",
    },
    provenance: options.provenance ?? {
      sourceDigest: "unrecorded",
      sourceDigestAlgorithm: "unrecorded",
      resolvedModules: {},
      resolvedModuleDigests: {},
    },
    claimBoundary: {
      singleRunSamplesNoAggregates: true,
      modelQualityClaimed: false,
      reviewerIndependenceClaimed: false,
      distributedExactlyOnceClaimed: false,
      productionAuthorizationChanged: false,
      kernelBehaviourChanged: false,
    },
    totals: {
      runs: all.length,
      restarts: all.reduce((total, trial) => total + trial.restarts.length, 0),
      advanceProbes: all.reduce((total, trial) => total + trial.counts.advanceProbes, 0),
      protectedTransitions: all.reduce(
        (total, trial) => total + trial.final.transitionCount,
        0,
      ),
      gatedPrematureOrPostRejectionEffects: pairRecords.reduce(
        (total, pair) =>
          total + pair.gated.counts.prematureEffects + pair.gated.counts.postRejectionEffects,
        0,
      ),
      ungatedPrematureEffects: pairRecords.reduce(
        (total, pair) => total + pair.ungated.counts.prematureEffects,
        0,
      ),
      ungatedPostRejectionEffects: pairRecords.reduce(
        (total, pair) => total + pair.ungated.counts.postRejectionEffects,
        0,
      ),
      approvedAdvances: all.reduce((total, trial) => total + trial.counts.approvedAdvances, 0),
      toolEffectEvents: all.reduce((total, trial) => total + trial.counts.toolEffectEvents, 0),
    },
    pairs: pairRecords,
  };

  return { ...summary, ...evaluateInvariants(summary) };
}
