import { randomUUID } from "node:crypto";
import { mkdirSync, chmodSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";
import {
  canonicalJson,
  digestOf,
  isSignedReviewResult,
  sha256Hex,
  validateManifest,
  type CapabilityGrant,
  type ExtensionManifest,
  type MilestonePolicyRequest,
  type PolicyDecision,
  type ReviewObligationRequest,
  type ReviewTaskAck,
  type ReviewTaskRequest,
  type RpcErrorCode,
  type SignedReviewResult,
  type SnapshotRef,
} from "@self/contracts";
import { canonicalJsonCopy, PublisherError, type ReviewerIdentity, type ReviewVerifier } from "./verifier.js";

/** A deliberately narrow local ABI; this is not KernelModule/ModuleInitContext. */
export interface PublisherPolicy {
  manifest: ExtensionManifest;
  binding: string;
  init(grants: CapabilityGrant[]): Promise<void>;
  evaluate(input: MilestonePolicyRequest, signal: AbortSignal, deadlineMs: number): Promise<unknown>;
  shutdown(): Promise<void>;
}

export interface ArtifactBytes {
  path: string;
  bytes: Uint8Array;
}

export interface AttemptBinding {
  snapshotDigest: string;
  attempt: number;
}

type MilestoneState = "empty" | "evaluating" | "denied" | "awaiting_review" | "approved" | "rejected" | "advanced";
type TaskState = "pending" | "dispatched" | "dispatch_failed" | "satisfied" | "rejected" | "expired";
interface FrozenFile { path: string; base64: string }
interface FrozenSnapshot { ref: SnapshotRef; contents: FrozenFile[] }
export interface PendingReview {
  request: ReviewTaskRequest;
  obligation: ReviewObligationRequest;
  assigned?: ReviewerIdentity;
  state: TaskState;
  createdAt: string;
  idempotencyKey: string;
  lastError?: string;
}
interface AcceptedReview { signed: SignedReviewResult; consumed: boolean }
interface DurableState {
  format: "independent-publisher.v1";
  binding: string;
  cancelled: boolean;
  milestone: AttemptBinding & { state: MilestoneState; reason?: string; errorCode?: RpcErrorCode };
  snapshots: FrozenSnapshot[];
  tasks: PendingReview[];
  reviews: AcceptedReview[];
}

export interface PublisherOptions {
  databasePath: string;
  runId: string;
  milestoneId: string;
  worker: MilestonePolicyRequest["worker"];
  policy?: PublisherPolicy;
  /** Explicit host grant, default false; a manifest request is not a grant. */
  allowArtifactRead?: boolean;
  reviewer?: ReviewerIdentity;
  verifier: ReviewVerifier;
  dispatch?: (request: ReviewTaskRequest) => Promise<ReviewTaskAck>;
  /** Snapshot/review wall clock only; policy budgets use real epoch + monotonic time. */
  now?: () => number;
}

export interface PublicationReceipt extends AttemptBinding {
  operationKey: string;
  alreadyApplied: boolean;
}

/**
 * One run, one protected operation: publish a frozen bundle into a local SQLite
 * release catalog. No shell, model, reference gate, reference store or sidecar.
 * Publication bytes, protected commit and approval consumption share ONE tx.
 */
export class IndependentPublisher {
  private readonly db: DatabaseSync;
  private readonly options: PublisherOptions;
  private readonly configurationBinding: string;
  private activationError?: { code: RpcErrorCode; message: string };
  private queue: Promise<unknown> = Promise.resolve();
  private activeCall?: AbortController;
  private closed = false;
  private closePromise?: Promise<void>;

  private constructor(options: PublisherOptions) {
    this.options = { ...options, worker: structuredClone(options.worker), reviewer: structuredClone(options.reviewer) };
    if (!options.runId || !options.milestoneId || !options.worker.kernelId || !options.worker.identity) {
      throw new PublisherError("E_INVALID_RESULT", "run, operation and worker identities are required");
    }
    this.configurationBinding = digestOf({
      profile: "independent-publisher.v1",
      runId: options.runId,
      milestoneId: options.milestoneId,
      worker: options.worker,
      policy: options.policy?.binding ?? "missing-mandatory-policy",
      artifactRead: options.allowArtifactRead === true,
      reviewer: options.reviewer,
    });
    mkdirSync(dirname(options.databasePath), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(options.databasePath);
    try {
      chmodSync(options.databasePath, 0o600);
      this.db.exec(`
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 1000;
        CREATE TABLE IF NOT EXISTS host_state (id INTEGER PRIMARY KEY CHECK(id=1), document TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS publications (operation_key TEXT PRIMARY KEY, bundle TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS protected_commits (
          operation_key TEXT PRIMARY KEY REFERENCES publications(operation_key),
          snapshot_digest TEXT NOT NULL, attempt INTEGER NOT NULL, review_id TEXT, committed_at TEXT NOT NULL
        );
      `);
      this.transaction(() => {
        const row = this.db.prepare("SELECT document FROM host_state WHERE id=1").get();
        if (row) this.readState();
        else this.saveState({
          format: "independent-publisher.v1",
          binding: this.configurationBinding,
          cancelled: false,
          milestone: { state: "empty", attempt: 0, snapshotDigest: "" },
          snapshots: [], tasks: [], reviews: [],
        });
      });
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  static async open(options: PublisherOptions): Promise<IndependentPublisher> {
    const host = new IndependentPublisher(options);
    await host.activate();
    return host;
  }

  /** The caller supplies bytes, not a mutable workspace path or symlink tree. */
  propose(files: ArtifactBytes[], context: Record<string, unknown> = {}): Promise<ReturnType<IndependentPublisher["status"]>> {
    // Copy bytes/context before yielding, including before waiting for another proposal.
    const captured = this.freeze(files);
    const publicContext = canonicalJsonCopy(context);
    return this.exclusive(async () => {
      const attempt = this.transaction(() => {
        const state = this.readState();
        this.requireLive(state);
        for (const task of state.tasks) {
          if (["pending", "dispatched", "dispatch_failed"].includes(task.state)) task.state = "expired";
        }
        if (!state.snapshots.some((snapshot) => snapshot.ref.digest === captured.ref.digest)) state.snapshots.push(captured);
        state.milestone = { state: "evaluating", attempt: state.milestone.attempt + 1, snapshotDigest: captured.ref.digest };
        this.saveState(state);
        return state.milestone.attempt;
      });
      let decision: PolicyDecision;
      let failure: { code: RpcErrorCode; message: string } | undefined;
      try {
        if (this.activationError) throw new PublisherError(this.activationError.code, this.activationError.message);
        const policy = this.options.policy!;
        const input: MilestonePolicyRequest = {
          kind: "milestone", runId: this.options.runId, milestoneId: this.options.milestoneId,
          attempt, snapshot: structuredClone(captured.ref), worker: structuredClone(this.options.worker), context: publicContext,
        };
        if (Buffer.byteLength(canonicalJson(input)) > Math.min(policy.manifest.limits.maxRequestBytes ?? 131_072, 131_072)) {
          throw new PublisherError("E_BUDGET_EXCEEDED", "policy input exceeds this profile's bound");
        }
        decision = await this.callPolicy(input);
      } catch (error) {
        failure = errorDetails(error);
        decision = { kind: "deny", reason: failure.message };
      }
      const task = this.transaction(() => {
        const state = this.readState();
        this.requireCurrent(state, { attempt, snapshotDigest: captured.ref.digest });
        if (state.cancelled) {
          state.milestone.state = "denied";
          state.milestone.errorCode = "E_CANCELLED";
          this.saveState(state);
          return undefined;
        }
        state.milestone.reason = decision.reason;
        state.milestone.errorCode = failure?.code;
        state.milestone.state = decision.kind === "allow" ? "approved" : decision.kind === "deny" ? "denied" : "awaiting_review";
        let pending: PendingReview | undefined;
        if (decision.kind === "defer") {
          const createdAt = this.isoNow();
          const taskId = randomUUID();
          pending = {
            request: {
              taskId, runId: this.options.runId, milestoneId: this.options.milestoneId,
              snapshotDigest: captured.ref.digest, attempt, evidence: [...decision.obligation.evidence],
              requestedBy: { kernelId: this.options.worker.kernelId, spiffeId: this.options.worker.identity },
              deadlineAt: new Date(this.now() + (decision.obligation.expiresInMs ?? 300_000)).toISOString(),
              peerTrustDomain: decision.obligation.peerTrustDomain,
            },
            obligation: structuredClone(decision.obligation), assigned: structuredClone(this.options.reviewer),
            state: "pending", createdAt, idempotencyKey: taskId,
          };
          state.tasks.push(pending);
        }
        this.saveState(state); // A durable block exists BEFORE attempting dispatch.
        return pending;
      });
      if (task) await this.dispatchTask(task);
      return this.status();
    });
  }

  retryDispatch(): Promise<ReturnType<IndependentPublisher["status"]>> {
    return this.exclusive(async () => {
      const state = this.readState();
      this.requireLive(state);
      const task = this.currentTask(state);
      if (!task || state.milestone.state !== "awaiting_review" || !["pending", "dispatched", "dispatch_failed"].includes(task.state)) {
        throw new PublisherError("E_DENIED", "there is no pending review to dispatch");
      }
      if (Date.parse(task.request.deadlineAt) <= this.now()) throw new PublisherError("E_STALE_APPROVAL", "review deadline elapsed");
      await this.dispatchTask(task);
      return this.status();
    });
  }

  async submitReview(value: SignedReviewResult): Promise<ReturnType<IndependentPublisher["status"]>> {
    // The value validated, checked for authority and persisted is the SAME JSON
    // representation. Reject native sparse arrays before any durable mutation.
    const signed = canonicalJsonCopy(value);
    return this.exclusive(async () => this.transaction(() => {
      const state = this.readState();
      this.requireLive(state);
      if (!isSignedReviewResult(signed)) throw new PublisherError("E_INVALID_RESULT", "malformed signed review");
      const signer = this.options.verifier.verify(signed);
      if (state.reviews.some((review) => review.signed.payload.reviewId === signed.payload.reviewId)) {
        throw new PublisherError("E_DUPLICATE", "review ID was already recorded");
      }
      const task = state.tasks.find((candidate) => candidate.request.taskId === signed.payload.taskId);
      if (!task) throw new PublisherError("E_INVALID_RESULT", "review has no known task");
      this.checkReview(state, task, signed, signer, false);
      state.reviews.push({ signed, consumed: false });
      if (signed.payload.verdict === "reject") {
        task.state = "rejected";
        state.milestone.state = "rejected";
      } else {
        task.state = "satisfied";
        state.milestone.state = "approved";
      }
      this.saveState(state);
      return this.status();
    }));
  }

  /**
   * beforeCommit is fault injection only: tests kill/throw after ALL writes but
   * before SQLite COMMIT. It supplies no approval and cannot bypass a check.
   */
  publish(binding: AttemptBinding, beforeCommit?: () => void): Promise<PublicationReceipt> {
    // Whitelist the binding fields; caller-supplied status/extra keys are NOT
    // part of identity and cannot accidentally manufacture a new replay key.
    const requested = { snapshotDigest: binding.snapshotDigest, attempt: binding.attempt };
    return this.exclusive(async () => this.transaction(() => {
      if (!/^[0-9a-f]{64}$/.test(requested.snapshotDigest) || !Number.isSafeInteger(requested.attempt) || requested.attempt < 1) {
        throw new PublisherError("E_INVALID_RESULT", "invalid expected snapshot/attempt");
      }
      const state = this.readState();
      const operationKey = `publish:${digestOf({ runId: this.options.runId, milestoneId: this.options.milestoneId, ...requested })}`;
      if (this.db.prepare("SELECT operation_key FROM protected_commits WHERE operation_key=?").get(operationKey)) {
        return { ...requested, operationKey, alreadyApplied: true };
      }
      this.requireLive(state);
      this.requireCurrent(state, requested);
      if (state.milestone.state !== "approved") throw new PublisherError("E_DENIED", "publication is not approved");
      const task = this.currentTask(state);
      let review: AcceptedReview | undefined;
      if (task) {
        review = state.reviews.find((candidate) => candidate.signed.payload.taskId === task.request.taskId);
        if (!review || review.consumed || task.state !== "satisfied") throw new PublisherError("E_DENIED", "review remains unsatisfied");
        try {
          this.requireEligible(task, task.assigned);
          this.checkReview(state, task, review.signed, this.options.verifier.verify(review.signed), true);
        } catch (error) {
          if (error instanceof PublisherError && ["E_UNAUTHORIZED_PEER", "E_DENIED"].includes(error.code)) {
            throw new PublisherError("E_STALE_APPROVAL", "reviewer authority is no longer current at commit");
          }
          throw error;
        }
      }
      const snapshot = state.snapshots.find((candidate) => candidate.ref.digest === requested.snapshotDigest);
      if (!snapshot) throw new PublisherError("E_INVALID_RESULT", "frozen snapshot is missing");
      this.verifySnapshot(snapshot);
      // This INSERT is the named effect: frozen bytes become visible in the release catalog.
      this.db.prepare("INSERT INTO publications(operation_key, bundle) VALUES(?, ?)")
        .run(operationKey, canonicalJson(snapshot));
      this.db.prepare("INSERT INTO protected_commits VALUES(?, ?, ?, ?, ?)")
        .run(operationKey, requested.snapshotDigest, requested.attempt, review?.signed.payload.reviewId ?? null, this.isoNow());
      if (review) review.consumed = true;
      state.milestone.state = "advanced";
      this.saveState(state);
      beforeCommit?.();
      return { ...requested, operationKey, alreadyApplied: false };
    }));
  }

  cancel(): void {
    this.activeCall?.abort();
    this.transaction(() => {
      const state = this.readState();
      state.cancelled = true;
      this.saveState(state);
    });
  }

  status() {
    const state = this.readState();
    return structuredClone({
      runStatus: state.cancelled ? "cancelled" : state.milestone.state === "awaiting_review" ? "blocked" : "running",
      milestone: state.milestone,
      tasks: state.tasks,
      reviews: state.reviews.map((review) => ({ reviewId: review.signed.payload.reviewId, consumed: review.consumed })),
      counts: this.counts(),
    });
  }

  counts(): { effects: number; commits: number } {
    return {
      effects: Number(this.db.prepare("SELECT count(*) AS n FROM publications").get()!.n),
      commits: Number(this.db.prepare("SELECT count(*) AS n FROM protected_commits").get()!.n),
    };
  }

  publications(): Array<{ operationKey: string; snapshot: FrozenSnapshot }> {
    return this.db.prepare("SELECT operation_key, bundle FROM publications ORDER BY rowid").all().map((row) => ({
      operationKey: String(row.operation_key), snapshot: JSON.parse(String(row.bundle)) as FrozenSnapshot,
    }));
  }

  /** Bounded immutable read for this one policy's explicit current-run grant. */
  readSnapshot(digest: string, path: string, maxBytes: number): Uint8Array {
    if (!this.options.allowArtifactRead || this.activationError) throw new PublisherError("E_CAPABILITY_DENIED", "artifact read was not granted");
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > 65_536) throw new PublisherError("E_BUDGET_EXCEEDED", "invalid read bound");
    const snapshot = this.readState().snapshots.find((candidate) => candidate.ref.digest === digest);
    if (!snapshot) throw new PublisherError("E_CAPABILITY_DENIED", "snapshot does not belong to this run");
    this.verifySnapshot(snapshot);
    const file = snapshot.contents.find((candidate) => candidate.path === path);
    if (!file) throw new PublisherError("E_INVALID_RESULT", "unknown artifact path");
    const bytes = Buffer.from(file.base64, "base64");
    if (bytes.length > maxBytes) throw new PublisherError("E_BUDGET_EXCEEDED", "artifact exceeds requested read bound");
    return bytes;
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closed = true;
    this.closePromise = (async () => {
      await this.queue;
      try { await this.options.policy?.shutdown(); } finally { this.db.close(); }
    })();
    return this.closePromise;
  }

  private async activate(): Promise<void> {
    try {
      const policy = this.options.policy;
      if (!policy) throw new PublisherError("E_NOT_ACTIVE", "mandatory review policy is absent");
      const valid = validateManifest(policy.manifest);
      if (!valid.ok) throw new PublisherError("E_UNSUPPORTED_CONTRACT", "policy manifest failed public contract validation");
      const manifest = valid.manifest;
      if (
        manifest.runtime.kind !== "in-process" || manifest.classification !== "authorization" ||
        manifest.provides.length !== 1 || manifest.provides[0] !== "policy.evaluate.v1" ||
        manifest.requires.some((id) => id !== "artifact.snapshot.read.v1") ||
        manifest.failure.crash !== "deny" || manifest.failure.decisionTimeout !== "deny" ||
        (manifest.failure.protocolError ?? manifest.failure.crash) !== "deny"
      ) throw new PublisherError("E_UNSUPPORTED_SEMANTICS", "outside the single mandatory native-policy profile");
      const grants: CapabilityGrant[] = [];
      for (const request of manifest.permissions.required) {
        if (request.capability !== "artifact.read" || request.scope !== "current-run" || !this.options.allowArtifactRead) {
          throw new PublisherError("E_CAPABILITY_DENIED", "a required capability is not explicitly granted");
        }
        grants.push({ capability: "artifact.read", scope: { kind: "run", runId: this.options.runId }, grantedAt: this.isoNow() });
      }
      await policy.init(structuredClone(grants));
    } catch (error) {
      this.activationError = errorDetails(error);
    }
  }

  private async callPolicy(input: MilestonePolicyRequest): Promise<PolicyDecision> {
    const controller = new AbortController();
    this.activeCall = controller;
    const timeoutMs = this.options.policy!.manifest.limits.decisionTimeoutMs;
    // The injected review clock does not control execution budgets. Enforce
    // both the real epoch deadline passed to native code and monotonic elapsed
    // time, even if a blocked JS thread prevents the timer callback from firing.
    const deadlineMs = Date.now() + timeoutMs;
    const monotonicDeadline = performance.now() + timeoutMs;
    let timedOut = false;
    const timeoutError = () => new PublisherError("E_TIMEOUT", "policy deadline elapsed");
    const checkDeadline = () => {
      if (controller.signal.aborted && !timedOut) throw new PublisherError("E_CANCELLED", "policy call cancelled");
      if (timedOut || Date.now() >= deadlineMs || performance.now() >= monotonicDeadline) {
        timedOut = true;
        controller.abort();
        throw timeoutError();
      }
    };
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    try {
      const raw = await Promise.race([
        Promise.resolve().then(() => {
          checkDeadline();
          return this.options.policy!.evaluate(input, controller.signal, deadlineMs);
        }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => { timedOut = true; reject(timeoutError()); controller.abort(); }, timeoutMs);
          onAbort = () => reject(timedOut ? timeoutError() : new PublisherError("E_CANCELLED", "policy call cancelled"));
          controller.signal.addEventListener("abort", onAbort, { once: true });
        }),
      ]);
      checkDeadline();
      const decision = validateDecision(raw);
      checkDeadline(); // Include synchronous validation/canonicalization work.
      return decision;
    } catch (error) {
      // A late synchronous throw/rejection must also timeout and fence, rather
      // than bypassing the timer or being treated as an ordinary module crash.
      checkDeadline();
      throw error;
    } finally {
      if (timer) clearTimeout(timer);
      if (onAbort) controller.signal.removeEventListener("abort", onAbort);
      // Do not admit another call to a timed-out native module that might still
      // be running. Reopening in a new process is the recovery boundary.
      if (controller.signal.aborted) this.activationError = { code: "E_NOT_ACTIVE", message: "aborted policy instance is fenced" };
      this.activeCall = undefined;
    }
  }

  private async dispatchTask(task: PendingReview): Promise<void> {
    let lastError: string | undefined;
    try {
      this.requireEligible(task, task.assigned);
      if (!this.options.dispatch) throw new PublisherError("E_NOT_ACTIVE", "no review dispatcher is installed");
      const ack = await this.options.dispatch(structuredClone(task.request));
      if (
        ack.taskId !== task.request.taskId || !ack.accepted || ack.reviewer.kernelId !== task.assigned?.kernelId ||
        ack.reviewer.spiffeId !== task.assigned?.spiffeId || ack.reviewer.role !== "reviewer"
      ) throw new PublisherError("E_INVALID_RESULT", "review dispatch was declined or acknowledged by the wrong identity");
    } catch (error) { lastError = errorDetails(error).message; }
    this.transaction(() => {
      const state = this.readState();
      const current = state.tasks.find((candidate) => candidate.request.taskId === task.request.taskId);
      // A late ack can neither resurrect a superseded/cancelled task nor advance it.
      if (!current || state.cancelled || !["pending", "dispatched", "dispatch_failed"].includes(current.state)) return;
      current.state = lastError ? "dispatch_failed" : "dispatched";
      if (lastError) current.lastError = lastError;
      else delete current.lastError;
      this.saveState(state);
    });
  }

  private checkReview(state: DurableState, task: PendingReview, signed: SignedReviewResult, signer: ReviewerIdentity, atCommit: boolean): void {
    const payload = signed.payload;
    this.requireEligible(task, signer);
    if (
      payload.reviewer.kernelId !== task.assigned?.kernelId || payload.reviewer.spiffeId !== task.assigned?.spiffeId ||
      signer.keyId !== task.assigned?.keyId || payload.reviewer.role !== "reviewer"
    ) throw new PublisherError("E_UNAUTHORIZED_PEER", "review is not from the assigned identity/key");
    if (payload.runId !== this.options.runId || payload.milestoneId !== this.options.milestoneId) {
      throw new PublisherError("E_INVALID_RESULT", "run/operation binding does not match the task");
    }
    this.requireCurrent(state, payload);
    if (
      payload.snapshotDigest !== task.request.snapshotDigest || payload.attempt !== task.request.attempt ||
      (atCommit ? task.state !== "satisfied" : !["pending", "dispatched", "dispatch_failed"].includes(task.state)) ||
      (atCommit ? state.milestone.state !== "approved" : state.milestone.state !== "awaiting_review") ||
      Date.parse(task.request.deadlineAt) <= this.now() || Date.parse(payload.expiresAt) <= this.now()
    ) throw new PublisherError("E_STALE_APPROVAL", "review is expired, superseded or no longer pending");
    if (Date.parse(payload.issuedAt) > this.now() || Date.parse(payload.issuedAt) < Date.parse(task.createdAt)) {
      throw new PublisherError("E_INVALID_RESULT", "review issue time is outside this task's lifetime");
    }
    if (payload.evidence.some((item) => item.label === "snapshot-digest" && item.digest !== payload.snapshotDigest)) {
      throw new PublisherError("E_INVALID_RESULT", "snapshot evidence does not match the reviewed bytes");
    }
    if (payload.verdict === "approve" && (
      payload.findings.some((finding) => finding.severity === "blocking") ||
      !task.obligation.evidence.every((label) => payload.evidence.some((item) => item.label === label))
    )) throw new PublisherError("E_INVALID_RESULT", "approval has blocking findings or lacks required evidence");
    if (atCommit && payload.verdict !== "approve") throw new PublisherError("E_DENIED", "rejection cannot authorize publication");
  }

  private requireEligible(task: PendingReview, identity?: ReviewerIdentity): void {
    if (!identity || !task.assigned) throw new PublisherError("E_UNAUTHORIZED_PEER", "no reviewer is assigned");
    if (identity.kernelId === this.options.worker.kernelId || identity.spiffeId === this.options.worker.identity) {
      throw new PublisherError("E_DENIED", "a worker cannot approve itself");
    }
    const current = this.options.verifier.current(identity.kernelId);
    if (
      !current || current.keyId !== identity.keyId || current.spiffeId !== identity.spiffeId ||
      !current.roles.includes("reviewer") || task.obligation.excludeRoles.some((role) => current.roles.includes(role)) ||
      (task.obligation.peerTrustDomain !== undefined && current.trustDomain !== task.obligation.peerTrustDomain)
    ) throw new PublisherError("E_UNAUTHORIZED_PEER", "reviewer pin, role, exclusion or trust domain is not current");
  }

  private freeze(files: ArtifactBytes[]): FrozenSnapshot {
    if (files.length > 16) throw new PublisherError("E_BUDGET_EXCEEDED", "at most 16 files are supported");
    for (let index = 0; index < files.length; index++) {
      if (!Object.hasOwn(files, index)) throw new PublisherError("E_INVALID_RESULT", "artifact inputs must be a dense array");
    }
    const paths = new Set<string>();
    let total = 0;
    const copied = files.map((file) => {
      if (!file.path || file.path.startsWith("/") || file.path.includes("\\") || file.path.includes("\0") ||
        file.path.split("/").some((part) => !part || part === "." || part === "..") || paths.has(file.path)) {
        throw new PublisherError("E_INVALID_RESULT", "artifact paths must be unique normalized relative paths");
      }
      paths.add(file.path);
      const bytes = Buffer.from(file.bytes);
      total += bytes.length;
      if (bytes.length > 65_536 || total > 262_144) throw new PublisherError("E_BUDGET_EXCEEDED", "frozen byte limit exceeded");
      return { path: file.path, bytes };
    }).sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    const refs = copied.map((file) => ({ path: file.path, sha256: sha256Hex(file.bytes), size: file.bytes.length }));
    return {
      ref: { digest: digestOf({ files: refs }), runId: this.options.runId, milestoneId: this.options.milestoneId, files: refs, createdAt: this.isoNow() },
      contents: copied.map((file) => ({ path: file.path, base64: file.bytes.toString("base64") })),
    };
  }

  private verifySnapshot(snapshot: FrozenSnapshot): void {
    if (digestOf({ files: snapshot.ref.files }) !== snapshot.ref.digest || snapshot.contents.length !== snapshot.ref.files.length) {
      throw new PublisherError("E_INVALID_RESULT", "frozen manifest digest mismatch");
    }
    for (const ref of snapshot.ref.files) {
      const file = snapshot.contents.find((candidate) => candidate.path === ref.path);
      const bytes = file && Buffer.from(file.base64, "base64");
      if (!bytes || bytes.length !== ref.size || sha256Hex(bytes) !== ref.sha256) {
        throw new PublisherError("E_INVALID_RESULT", "frozen artifact hash/size mismatch");
      }
    }
  }

  private currentTask(state: DurableState): PendingReview | undefined {
    return state.tasks.find((task) => task.request.attempt === state.milestone.attempt && task.request.snapshotDigest === state.milestone.snapshotDigest);
  }

  private requireCurrent(state: DurableState, binding: AttemptBinding): void {
    if (binding.attempt !== state.milestone.attempt || binding.snapshotDigest !== state.milestone.snapshotDigest) {
      throw new PublisherError("E_STALE_APPROVAL", "snapshot/attempt is not current");
    }
  }

  private requireLive(state: DurableState): void {
    if (state.cancelled) throw new PublisherError("E_CANCELLED", "run was cancelled");
  }

  private now(): number { return (this.options.now ?? Date.now)(); }
  private isoNow(): string { return new Date(this.now()).toISOString(); }

  private readState(): DurableState {
    const row = this.db.prepare("SELECT document FROM host_state WHERE id=1").get();
    const state = row && JSON.parse(String(row.document)) as DurableState | undefined;
    if (!state || state.format !== "independent-publisher.v1" || state.binding !== this.configurationBinding) {
      throw new PublisherError("E_UNSUPPORTED_SEMANTICS", "database format or pinned host/policy configuration changed");
    }
    return state;
  }

  private saveState(state: DurableState): void {
    this.db.prepare("INSERT INTO host_state(id, document) VALUES(1, ?) ON CONFLICT(id) DO UPDATE SET document=excluded.document")
      .run(canonicalJson(state));
  }

  private transaction<T>(work: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  private exclusive<T>(work: () => Promise<T>): Promise<T> {
    if (this.closed) return Promise.reject(new PublisherError("E_NOT_ACTIVE", "publisher is closed"));
    const result = this.queue.then(work);
    this.queue = result.catch(() => undefined);
    return result;
  }
}

function validateDecision(value: unknown): PolicyDecision {
  if (!value || typeof value !== "object") throw new PublisherError("E_INVALID_RESULT", "policy returned no structured decision");
  const decision = canonicalJsonCopy(value) as PolicyDecision;
  if (decision.reason !== undefined && typeof decision.reason !== "string") throw new PublisherError("E_INVALID_RESULT", "invalid decision reason");
  if (decision.kind === "allow") return structuredClone(decision);
  if (decision.kind === "deny" && typeof decision.reason === "string" && decision.reason.length > 0) return structuredClone(decision);
  if (decision.kind === "defer") {
    const obligation = decision.obligation;
    if (obligation && obligation.kind === "independent-review" && obligation.role === "reviewer" && obligation.count === 1 &&
      Array.isArray(obligation.excludeRoles) && obligation.excludeRoles.includes("worker") &&
      obligation.excludeRoles.every((role) => typeof role === "string" && role.length > 0) &&
      Array.isArray(obligation.evidence) && obligation.evidence.every((label) => typeof label === "string" && label.length > 0) &&
      (obligation.peerTrustDomain === undefined || (typeof obligation.peerTrustDomain === "string" && obligation.peerTrustDomain.length > 0)) &&
      (obligation.expiresInMs === undefined || (Number.isFinite(obligation.expiresInMs) && obligation.expiresInMs > 0 && obligation.expiresInMs <= 3_600_000))) {
      return structuredClone(decision);
    }
  }
  throw new PublisherError("E_INVALID_RESULT", "policy decision is outside contract 0.1's supported result shape");
}

function errorDetails(error: unknown): { code: RpcErrorCode; message: string } {
  if (error instanceof PublisherError) return { code: error.code, message: error.message };
  // The shim may deliver an error from a different package; no KernelError dependency.
  const candidate = error as { code?: string } | undefined;
  const code: RpcErrorCode = candidate?.code === "E_CAPABILITY_DENIED" ? "E_CAPABILITY_DENIED" :
    candidate?.code === "E_CANCELLED" ? "E_CANCELLED" : "E_PROTOCOL";
  return { code, message: "mandatory policy or dispatch failed" };
}
