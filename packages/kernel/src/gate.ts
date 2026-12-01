import {
  digestOf,
  isSignedReviewResult,
  type PolicyDecision,
  type PolicyEvaluationRequest,
  type ReviewObligationRequest,
  type ReviewTaskAck,
  type ReviewTaskRequest,
  type SignedReviewResult,
  type SnapshotRef,
} from "@self/contracts";
import { newId, systemClock, type Clock } from "./clock.js";
import { KernelError, policyFailureAction } from "./errors.js";
import type { ExtensionHost } from "./host.js";
import type {
  ApprovalRecord,
  MilestoneRecord,
  MilestoneState,
  ObligationRecord,
  ObligationState,
  RunRecord,
  Store,
} from "./store.js";
import type { ArtifactPort, ReviewPort } from "./types.js";

export interface DecisionTrace {
  extensionId: string;
  decision:
    | PolicyDecision
    | { kind: "failure"; reason: string; code?: string };
  elapsedMs: number;
}

export interface ProposalResult {
  runId: string;
  milestoneId: string;
  attempt: number;
  snapshotDigest: string;
  state: MilestoneState;
  decisions: DecisionTrace[];
  obligations: ObligationRecord[];
  blocked: boolean;
  reason?: string;
}

export interface ReviewSubmissionResult {
  accepted: boolean;
  state: MilestoneState;
  obligationState: ObligationState;
  approvals: number;
  required: number;
  reason?: string;
}

export interface AdvanceResult {
  advanced: boolean;
  state: MilestoneState;
  effectId?: string;
  alreadyApplied: boolean;
  reason?: string;
}

export interface GateOptions {
  kernelId: string;
  store: Store;
  artifacts: ArtifactPort;
  host: ExtensionHost;
  review: ReviewPort;
  clock?: Clock;
  workerSpiffeId?: string;
  reviewTtlMs?: number;
  observations?: import("./types.js").ObservationSink;
}

interface ProposedObligation {
  policyId: string;
  request: ReviewObligationRequest;
}

/**
 * Owns the protected transition. Policy modules can deny or defer; they cannot
 * grant authority, consume an approval, or advance a milestone themselves.
 */
export class ReviewGate {
  private readonly clock: Clock;
  private readonly reviewTtlMs: number;
  private readonly proposalLocks = new Map<string, Promise<void>>();

  constructor(private readonly options: GateOptions) {
    this.clock = options.clock ?? systemClock;
    this.reviewTtlMs = options.reviewTtlMs ?? 300_000;
  }

  async proposeMilestone(input: {
    runId: string;
    milestoneId: string;
    sourceDir: string;
    exclude?: string[];
    context?: Record<string, unknown>;
  }): Promise<ProposalResult> {
    const key = `${input.runId}\0${input.milestoneId}`;
    const predecessor = this.proposalLocks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.proposalLocks.set(key, current);
    try {
      await predecessor;
      return await this.proposeMilestoneUnlocked(input);
    } finally {
      release();
      if (this.proposalLocks.get(key) === current) this.proposalLocks.delete(key);
    }
  }

  private async proposeMilestoneUnlocked(input: {
    runId: string;
    milestoneId: string;
    sourceDir: string;
    exclude?: string[];
    context?: Record<string, unknown>;
  }): Promise<ProposalResult> {
    const run = this.requireLiveRun(input.runId);

    const snapshot = await this.options.artifacts.createSnapshot({
      runId: input.runId,
      milestoneId: input.milestoneId,
      sourceDir: input.sourceDir,
      exclude: input.exclude,
      now: this.clock.now(),
    });
    this.options.store.putSnapshot(snapshot);

    const previous = this.options.store.getMilestone(input.runId, input.milestoneId);
    const attempt = (previous?.attempt ?? 0) + 1;
    const now = this.clock.nowIso();

    const traces: DecisionTrace[] = [];
    const denials: Array<{ extensionId: string; reason: string }> = [];
    const defers: ProposedObligation[] = [];

    const providers = this.options.host.listRegisteredProviders("policy.evaluate.v1");
    for (const provider of providers) {
      if (provider.state !== "active") {
        try {
          await this.options.host.activate(provider.extensionId);
        } catch {
          // recorded below by re-reading the state
        }
      }
    }

    const ready = this.options.host.listRegisteredProviders("policy.evaluate.v1");
    for (const provider of ready) {
      const { extensionId, manifest } = provider;
      if (provider.state !== "active") {
        const reason = `policy_unavailable:${extensionId}`;
        const failClosed =
          manifest.classification === "authorization" &&
          (manifest.failure.crash === "deny" ||
            (provider.protocolFailure && manifest.failure.protocolError === "deny"));
        traces.push({
          extensionId,
          decision: { kind: "failure", reason, code: "E_NOT_ACTIVE" },
          elapsedMs: 0,
        });
        if (failClosed) denials.push({ extensionId, reason });
        else this.emit(input.runId, "policy.skipped", { extensionId, reason });
        continue;
      }
      if (manifest.classification !== "authorization") {
        // Observation modules can never veto or authorize. Refuse to treat them
        // as policy even if a malformed registration claims the interface.
        traces.push({
          extensionId,
          decision: {
            kind: "failure",
            reason: "observation module cannot provide policy",
            code: "E_PROTOCOL",
          },
          elapsedMs: 0,
        });
        denials.push({ extensionId, reason: "invalid_policy_classification" });
        continue;
      }

      const request: PolicyEvaluationRequest = {
        kind: "milestone",
        runId: input.runId,
        milestoneId: input.milestoneId,
        attempt,
        snapshot,
        worker: {
          kernelId: run.workerKernelId,
          identity: run.workerIdentity,
          roles: run.workerRoles,
        },
        context: input.context ?? {},
      };

      const started = Date.now();
      try {
        const raw = await this.options.host.invoke(
          extensionId,
          "policy.evaluate.v1",
          request,
          {
            runId: input.runId,
            timeoutMs: manifest.limits.decisionTimeoutMs,
            idempotencyKey: `policy:${input.runId}:${input.milestoneId}:${snapshot.digest}:${attempt}:${extensionId}`,
          },
        );
        const decision = parsePolicyDecision(raw);
        if (!decision) {
          const reason = `invalid_decision:${extensionId}`;
          traces.push({
            extensionId,
            decision: { kind: "failure", reason, code: "E_INVALID_RESULT" },
            elapsedMs: Date.now() - started,
          });
          if ((manifest.failure.protocolError ?? manifest.failure.crash) === "deny") {
            denials.push({ extensionId, reason });
          } else {
            this.emit(input.runId, "policy.failure_ignored", {
              extensionId,
              code: "E_INVALID_RESULT",
            });
          }
          continue;
        }
        traces.push({
          extensionId,
          decision,
          elapsedMs: Date.now() - started,
        });
        if (decision.kind === "deny") {
          denials.push({ extensionId, reason: decision.reason });
        } else if (decision.kind === "defer") {
          defers.push({ policyId: extensionId, request: decision.obligation });
        }
      } catch (error) {
        const code =
          error instanceof KernelError ? error.code : ("E_PROTOCOL" as const);
        const failureAction = policyFailureAction(manifest.failure, code);
        const reason = `policy_failure:${extensionId}:${code}`;
        traces.push({
          extensionId,
          decision: { kind: "failure", reason, code },
          elapsedMs: Date.now() - started,
        });
        if (failureAction === "deny") {
          denials.push({ extensionId, reason });
        } else {
          this.emit(input.runId, "policy.failure_ignored", {
            extensionId,
            code,
          });
        }
      }
    }

    let state: MilestoneState;
    let reason: string | undefined;
    if (denials.length > 0) {
      state = "denied";
      reason = denials.map((denial) => denial.reason).join("; ");
    } else if (defers.length > 0) {
      state = "awaiting_review";
    } else {
      state = "approved";
    }

    const created: ObligationRecord[] = [];
    this.options.store.transaction(() => {
      this.requireLiveRun(input.runId);
      const current = this.options.store.getMilestone(input.runId, input.milestoneId);
      if (current?.attempt !== previous?.attempt) {
        throw new KernelError("E_STALE_APPROVAL", "milestone changed while policy was evaluating");
      }
      if (previous && previous.attempt < attempt) {
        for (const obligation of this.options.store.listObligations({
          runId: input.runId,
          milestoneId: input.milestoneId,
          states: ["pending", "dispatched", "dispatch_failed", "satisfied"],
        })) {
          this.options.store.updateObligation(obligation.id, { state: "expired" });
          this.emit(input.runId, "review.obligation_expired", {
            obligationId: obligation.id,
            reason: "new_attempt",
          });
          if (this.options.store.listApprovals(obligation.id).length > 0) {
            this.emit(input.runId, "approval.invalidated", {
              obligationId: obligation.id,
              reason: "new_attempt",
            });
          }
        }
      }

      this.options.store.upsertMilestone({
        runId: input.runId,
        milestoneId: input.milestoneId,
        state,
        snapshotDigest: snapshot.digest,
        attempt,
        updatedAt: now,
      });

      for (const deferred of state === "awaiting_review" ? defers : []) {
        const obligation = this.buildObligation(
          run,
          snapshot,
          attempt,
          deferred,
          now,
        );
        const result = this.options.store.createObligation(obligation);
        created.push(result.record);
      }

      this.syncRunStatus(input.runId, now);
    });

    this.emit(input.runId, "milestone.proposed", {
      milestoneId: input.milestoneId,
      attempt,
      snapshotDigest: snapshot.digest,
      state,
    });
    for (const trace of traces) {
      this.emit(input.runId, "policy.decision", {
        milestoneId: input.milestoneId,
        extensionId: trace.extensionId,
        kind: trace.decision.kind,
        elapsedMs: trace.elapsedMs,
        reason:
          "reason" in trace.decision ? trace.decision.reason : undefined,
      });
    }

    if (state === "awaiting_review") {
      for (const obligation of created) {
        await this.dispatch(obligation);
      }
    }

    const obligations = this.options.store.listObligations({
      runId: input.runId,
      milestoneId: input.milestoneId,
    });
    return {
      runId: input.runId,
      milestoneId: input.milestoneId,
      attempt,
      snapshotDigest: snapshot.digest,
      state,
      decisions: traces,
      obligations,
      blocked: state === "awaiting_review",
      reason,
    };
  }

  async submitReview(signed: SignedReviewResult): Promise<ReviewSubmissionResult> {
    signed = structuredClone(signed);
    if (!isSignedReviewResult(signed)) {
      throw new KernelError("E_INVALID_RESULT", "malformed signed review result");
    }
    const verified = await this.options.review.verifyResult(signed);
    const payload = verified.payload;
    const peer = verified.reviewer;
    const now = this.clock.nowIso();
    const nowMs = Date.parse(now);

    const obligation = this.options.store.getObligationByTaskId(payload.taskId);
    if (!obligation) {
      throw new KernelError("E_INVALID_RESULT", `unknown review task ${payload.taskId}`);
    }
    const milestone = this.options.store.getMilestone(
      obligation.runId,
      obligation.milestoneId,
    );
    if (!milestone) {
      throw new KernelError("E_INVALID_RESULT", "review refers to an unknown milestone");
    }
    const run = this.requireLiveRun(obligation.runId);

    if (this.options.store.getApprovalByReviewId(payload.reviewId)) {
      throw new KernelError("E_DUPLICATE", `review ${payload.reviewId} already received`);
    }

    this.assertBinding(obligation, milestone, payload);

    if (peer.peerId !== payload.reviewer.kernelId) {
      throw new KernelError("E_INVALID_RESULT", "reviewer kernel id does not match signature");
    }
    if (peer.spiffeId !== payload.reviewer.spiffeId) {
      throw new KernelError("E_INVALID_RESULT", "reviewer SPIFFE id does not match pairing");
    }
    if (peer.revokedAt) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer has been revoked");
    }
    if (!peer.roles.includes("reviewer") || payload.reviewer.role !== "reviewer") {
      throw new KernelError("E_DENIED", "reviewer lacks the reviewer role");
    }
    if (
      obligation.peerTrustDomain &&
      peer.trustDomain !== obligation.peerTrustDomain
    ) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer trust domain is excluded");
    }
    if (peer.peerId === run.workerKernelId) {
      throw new KernelError("E_DENIED", "self-approval is not permitted");
    }
    if (
      obligation.excludeRoles.includes(payload.reviewer.role) ||
      obligation.excludeRoles.some((role) => peer.roles.includes(role))
    ) {
      throw new KernelError("E_DENIED", "reviewer authority is excluded by the obligation");
    }
    if (obligation.state !== "dispatched" || obligation.reviewerKernelId !== peer.peerId) {
      throw new KernelError("E_DENIED", "reviewer is not assigned to the pending review");
    }
    if (payload.verdict === "approve") {
      const labels = new Set(payload.evidence.map((evidence) => evidence.label));
      if (
        !obligation.evidence.every((label) => labels.has(label)) ||
        payload.evidence.some(
          (evidence) => evidence.label === "snapshot-digest" && evidence.digest !== payload.snapshotDigest,
        ) ||
        payload.findings.some((finding) => finding.severity === "blocking")
      ) {
        throw new KernelError("E_INVALID_RESULT", "approval does not satisfy the required evidence");
      }
    }

    if (
      !Number.isFinite(Date.parse(payload.issuedAt)) ||
      Date.parse(payload.issuedAt) > nowMs + 60_000
    ) {
      throw new KernelError("E_INVALID_RESULT", "review issuedAt is invalid");
    }
    if (
      !Number.isFinite(Date.parse(payload.expiresAt)) ||
      Date.parse(payload.expiresAt) <= Date.parse(payload.issuedAt)
    ) {
      throw new KernelError("E_INVALID_RESULT", "review expiry is invalid");
    }
    if (Date.parse(obligation.deadlineAt) <= nowMs) {
      this.expireObligation(obligation, now);
      throw new KernelError("E_STALE_APPROVAL", "review obligation has expired", {
        details: { deadlineAt: obligation.deadlineAt },
      });
    }
    if (Date.parse(payload.expiresAt) <= nowMs) {
      throw new KernelError("E_STALE_APPROVAL", "review has expired", {
        details: { expiresAt: payload.expiresAt },
      });
    }

    for (const existing of this.options.store.listApprovals(obligation.id)) {
      if (existing.reviewerId === peer.peerId) {
        throw new KernelError(
          "E_DUPLICATE",
          "this reviewer already returned a result for the obligation",
        );
      }
    }

    const approval: ApprovalRecord = {
      id: newId("apr"),
      obligationId: obligation.id,
      reviewId: payload.reviewId,
      runId: payload.runId,
      milestoneId: payload.milestoneId,
      snapshotDigest: payload.snapshotDigest,
      attempt: payload.attempt,
      reviewerId: peer.peerId,
      reviewerSpiffeId: peer.spiffeId,
      reviewerRole: payload.reviewer.role,
      verdict: payload.verdict,
      issuedAt: payload.issuedAt,
      expiresAt: payload.expiresAt,
      receivedAt: now,
      signatureJson: JSON.stringify(signed.signature),
      payloadJson: JSON.stringify(payload),
    };

    let resultingState: MilestoneState = milestone.state;
    let obligationState: ObligationState = obligation.state;
    let approvalCount = 0;

    this.options.store.transaction(() => {
      this.requireLiveRun(run.runId);
      const currentMilestone = this.options.store.getMilestone(run.runId, milestone.milestoneId);
      const currentObligation = this.options.store.getObligation(obligation.id);
      if (!currentMilestone || !currentObligation) {
        throw new KernelError("E_STALE_APPROVAL", "review is no longer pending");
      }
      this.assertBinding(currentObligation, currentMilestone, payload);
      if (currentObligation.state !== "dispatched" || currentObligation.reviewerKernelId !== peer.peerId) {
        throw new KernelError("E_STALE_APPROVAL", "review assignment changed");
      }
      const currentPeer = this.options.store.getPeer(peer.peerId);
      if (
        !currentPeer ||
        currentPeer.revokedAt ||
        currentPeer.fingerprint !== signed.signature.kid ||
        currentPeer.spiffeId !== peer.spiffeId ||
        currentPeer.trustDomain !== peer.trustDomain ||
        !currentPeer.roles.includes("reviewer") ||
        currentObligation.excludeRoles.some((role) => currentPeer.roles.includes(role))
      ) {
        throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer no longer has paired authority");
      }
      const inserted = this.options.store.insertApproval(approval);
      if (!inserted.inserted) {
        throw new KernelError("E_DUPLICATE", "duplicate review delivery");
      }

      if (payload.verdict === "reject") {
        this.options.store.updateObligation(obligation.id, { state: "rejected" });
        for (const sibling of this.options.store
          .listObligations({
            runId: obligation.runId,
            milestoneId: obligation.milestoneId,
            states: ["pending", "dispatched", "dispatch_failed", "satisfied"],
          })
          .filter(
            (candidate) =>
              candidate.id !== obligation.id &&
              candidate.snapshotDigest === obligation.snapshotDigest &&
              candidate.attempt === obligation.attempt,
          )) {
          this.options.store.updateObligation(sibling.id, { state: "expired" });
        }
        this.options.store.upsertMilestone({
          ...milestone,
          state: "rejected",
          updatedAt: now,
        });
        this.syncRunStatus(run.runId, now);
        resultingState = "rejected";
        obligationState = "rejected";
        return;
      }

      const qualifying = this.qualifyingApprovals(obligation, nowMs);
      approvalCount = qualifying.length;
      if (qualifying.length >= obligation.requiredCount) {
        this.options.store.updateObligation(obligation.id, { state: "satisfied" });
        obligationState = "satisfied";
        const currentObligations = this.options.store
          .listObligations({
            runId: obligation.runId,
            milestoneId: obligation.milestoneId,
          })
          .filter(
            (candidate) =>
              candidate.snapshotDigest === obligation.snapshotDigest &&
              candidate.attempt === obligation.attempt,
          );
        const allSatisfied =
          currentObligations.length > 0 &&
          currentObligations.every((candidate) => candidate.state === "satisfied");
        if (allSatisfied) {
          this.options.store.upsertMilestone({
            ...milestone,
            state: "approved",
            updatedAt: now,
          });
          this.syncRunStatus(run.runId, now);
          resultingState = "approved";
        } else {
          // Another independent obligation still protects this same snapshot.
          // It must not be stranded by approving the milestone too early.
          this.options.store.upsertMilestone({
            ...milestone,
            state: "awaiting_review",
            updatedAt: now,
          });
          this.syncRunStatus(run.runId, now);
          resultingState = "awaiting_review";
        }
      } else {
        obligationState = obligation.state;
      }
    });

    this.emit(run.runId, "review.received", {
      milestoneId: obligation.milestoneId,
      obligationId: obligation.id,
      reviewId: payload.reviewId,
      verdict: payload.verdict,
      reviewerId: peer.peerId,
      approvals: approvalCount,
      required: obligation.requiredCount,
    });

    return {
      accepted: true,
      state: resultingState,
      obligationState,
      approvals: approvalCount,
      required: obligation.requiredCount,
    };
  }

  async advance(runId: string, milestoneId: string): Promise<AdvanceResult> {
    const { result, milestone } = this.options.store.transaction(() =>
      this.advanceUnderLock(runId, milestoneId),
    );
    if (!result.alreadyApplied) {
      this.emit(runId, "milestone.advanced", {
        milestoneId,
        effectId: result.effectId,
        snapshotDigest: milestone.snapshotDigest,
        attempt: milestone.attempt,
      });
    }
    return result;
  }

  private advanceUnderLock(runId: string, milestoneId: string): {
    result: AdvanceResult;
    milestone: MilestoneRecord;
  } {
    const milestone = this.options.store.getMilestone(runId, milestoneId);
    if (!milestone) {
      throw new KernelError("E_INVALID_RESULT", `unknown milestone ${milestoneId}`);
    }
    const key = `advance:${runId}:${milestoneId}:${milestone.snapshotDigest}:${milestone.attempt}`;

    if (milestone.state === "advanced") {
      const existing = this.options.store.getTransition(key);
      return {
        milestone,
        result: {
          advanced: true,
          state: "advanced",
          effectId: existing?.idempotencyKey,
          alreadyApplied: true,
        },
      };
    }
    this.requireLiveRun(runId);
    if (milestone.state !== "approved") {
      throw new KernelError(
        "E_DENIED",
        `milestone is ${milestone.state}; advance requires an approved review`,
      );
    }

    const obligations = this.options.store
      .listObligations({ runId, milestoneId })
      .filter(
        (obligation) =>
          obligation.snapshotDigest === milestone.snapshotDigest &&
          obligation.attempt === milestone.attempt,
      );
    const now = this.clock.nowIso();
    for (const obligation of obligations) {
      if (obligation.state !== "satisfied") {
        throw new KernelError(
          "E_DENIED",
          `obligation ${obligation.id} is ${obligation.state}`,
        );
      }
      const qualifying = this.qualifyingApprovals(obligation, Date.parse(now));
      if (qualifying.length < obligation.requiredCount) {
        throw new KernelError(
          "E_STALE_APPROVAL",
          "approval is stale, expired or insufficient for the current snapshot",
        );
      }
    }

    const inserted = this.options.store.insertTransition({
      idempotencyKey: key,
      runId,
      milestoneId,
      fromState: "approved",
      toState: "advanced",
      appliedAt: now,
      data: {
        snapshotDigest: milestone.snapshotDigest,
        attempt: milestone.attempt,
        approvals: obligations.map((obligation) => obligation.id),
      },
    });
    if (inserted.inserted) {
      for (const obligation of obligations) {
        this.options.store.consumeApprovals(obligation.id, now);
      }
      this.options.store.upsertMilestone({ ...milestone, state: "advanced", updatedAt: now });
      this.syncRunStatus(runId, now);
    }

    return {
      milestone,
      result: {
        advanced: true,
        state: "advanced",
        effectId: key,
        alreadyApplied: !inserted.inserted,
      },
    };
  }

  /**
   * Re-dispatches `pending`/`dispatch_failed` obligations of a live run before
   * their deadline without advancing anything: the milestone only moves through
   * `submitReview`/`advance`, so a retry that fails again simply re-records
   * `dispatch_failed` with a fresh `lastError`. Retries reuse the durable task
   * id, so the reviewer treats the retry as an idempotent duplicate; a task it
   * had terminally failed is re-armed for a fresh attempt there.
   */
  async retryDispatch(runId: string, milestoneId: string): Promise<ObligationRecord[]> {
    this.requireLiveRun(runId);
    const obligations = this.options.store.listObligations({
      runId,
      milestoneId,
      states: ["dispatch_failed", "pending"],
    });
    for (const obligation of obligations) {
      await this.dispatch(obligation);
    }
    return this.options.store.listObligations({ runId, milestoneId });
  }

  status(runId: string, milestoneId: string): {
    run: RunRecord;
    milestone: MilestoneRecord | undefined;
    obligations: ObligationRecord[];
    approvals: ApprovalRecord[];
  } {
    const run = this.requireRun(runId);
    const milestone = this.options.store.getMilestone(runId, milestoneId);
    const obligations = this.options.store.listObligations({ runId, milestoneId });
    const approvals = obligations.flatMap((obligation) =>
      this.options.store.listApprovals(obligation.id),
    );
    return { run, milestone, obligations, approvals };
  }

  private async dispatch(obligation: ObligationRecord): Promise<void> {
    const taskId = this.options.store.transaction(() => {
      const pending = this.pendingDispatch(obligation.id);
      if (!pending) return undefined;
      if (pending.taskId) return pending.taskId;
      const id = newId("task");
      this.options.store.updateObligation(pending.id, { taskId: id });
      return id;
    });
    if (!taskId) return;
    const request: ReviewTaskRequest = {
      taskId,
      runId: obligation.runId,
      milestoneId: obligation.milestoneId,
      snapshotDigest: obligation.snapshotDigest,
      attempt: obligation.attempt,
      evidence: obligation.evidence,
      requestedBy: {
        kernelId: this.options.kernelId,
        spiffeId:
          this.options.workerSpiffeId ??
          `spiffe://self.local/kernel/${this.options.kernelId}`,
      },
      deadlineAt: obligation.deadlineAt,
      peerTrustDomain: obligation.peerTrustDomain,
    };

    let ack: ReviewTaskAck | undefined;
    let error: string | undefined;
    try {
      ack = await this.options.review.requestReview(request);
      if (!ack.accepted) {
        error = ack.reason ?? "reviewer declined task";
      } else if (
        ack.taskId !== taskId ||
        ack.reviewer?.role !== "reviewer" ||
        !ack.reviewer.kernelId ||
        !ack.reviewer.spiffeId
      ) {
        ack = undefined;
        error = "reviewer returned an invalid acknowledgement";
      }
    } catch (caught) {
      ack = undefined;
      error = caught instanceof Error ? caught.message : String(caught);
    }

    const persisted = this.options.store.transaction(() => {
      if (this.pendingDispatch(obligation.id)?.taskId !== taskId) return false;
      this.options.store.updateObligation(
        obligation.id,
        ack?.accepted
          // An accepted dispatch supersedes any earlier failed attempt for this
          // task id, so its diagnostic is cleared explicitly. Every other
          // transition preserves `lastError` unless it records a newer failure.
          ? {
              state: "dispatched",
              reviewerKernelId: ack.reviewer.kernelId,
              lastError: null,
            }
          : { state: "dispatch_failed", lastError: error ?? "dispatch failed" },
      );
      return true;
    });
    if (!persisted) return;
    if (ack?.accepted) {
      this.emit(obligation.runId, "review.dispatched", {
        obligationId: obligation.id,
        taskId,
        reviewerId: ack.reviewer.kernelId,
      });
    } else {
      this.emit(obligation.runId, "review.dispatch_failed", {
        obligationId: obligation.id,
        taskId,
        error,
      });
    }
  }

  private pendingDispatch(id: string): ObligationRecord | undefined {
    const obligation = this.options.store.getObligation(id);
    if (!obligation || (obligation.state !== "pending" && obligation.state !== "dispatch_failed")) {
      return undefined;
    }
    const run = this.options.store.getRun(obligation.runId);
    return run?.status === "blocked" && Date.parse(obligation.deadlineAt) > this.clock.now().getTime()
      ? obligation
      : undefined;
  }

  private buildObligation(
    run: RunRecord,
    snapshot: SnapshotRef,
    attempt: number,
    deferred: ProposedObligation,
    now: string,
  ): ObligationRecord {
    const request = deferred.request;
    const deadlineAt = new Date(
      Date.parse(now) + (request.expiresInMs ?? this.reviewTtlMs),
    ).toISOString();
    return {
      id: newId("obl"),
      runId: run.runId,
      milestoneId: snapshot.milestoneId,
      snapshotDigest: snapshot.digest,
      attempt,
      policyId: deferred.policyId,
      kind: request.kind,
      state: "pending",
      requiredCount: request.count,
      excludeRoles: request.excludeRoles,
      evidence: request.evidence,
      peerTrustDomain: request.peerTrustDomain,
      idempotencyKey: `review:${run.runId}:${snapshot.milestoneId}:${snapshot.digest}:${attempt}:${deferred.policyId}`,
      createdAt: now,
      deadlineAt,
    };
  }

  private assertBinding(
    obligation: ObligationRecord,
    milestone: MilestoneRecord,
    payload: SignedReviewResult["payload"],
  ): void {
    if (payload.taskId !== obligation.taskId) {
      throw new KernelError("E_INVALID_RESULT", "review task id mismatch");
    }
    if (
      payload.runId !== obligation.runId ||
      payload.milestoneId !== obligation.milestoneId ||
      payload.snapshotDigest !== obligation.snapshotDigest ||
      payload.attempt !== obligation.attempt
    ) {
      throw new KernelError(
        "E_STALE_APPROVAL",
        "review is not bound to the current obligation",
      );
    }
    if (
      milestone.state !== "awaiting_review" ||
      milestone.snapshotDigest !== payload.snapshotDigest ||
      milestone.attempt !== payload.attempt
    ) {
      throw new KernelError(
        "E_STALE_APPROVAL",
        "review does not match the current milestone state",
      );
    }
  }

  private qualifyingApprovals(
    obligation: ObligationRecord,
    nowMs: number,
  ): ApprovalRecord[] {
    if (Date.parse(obligation.deadlineAt) <= nowMs) return [];
    const seen = new Set<string>();
    const qualifying: ApprovalRecord[] = [];
    for (const approval of this.options.store.listApprovals(obligation.id)) {
      if (approval.verdict !== "approve") continue;
      if (approval.reviewerId !== obligation.reviewerKernelId) continue;
      if (approval.consumedAt) continue;
      if (Date.parse(approval.expiresAt) <= nowMs) continue;
      if (approval.snapshotDigest !== obligation.snapshotDigest) continue;
      if (approval.attempt !== obligation.attempt) continue;
      const peer = this.options.store.getPeer(approval.reviewerId);
      if (
        !peer ||
        peer.revokedAt ||
        !peer.roles.includes("reviewer") ||
        peer.spiffeId !== approval.reviewerSpiffeId ||
        obligation.excludeRoles.some((role) => peer.roles.includes(role)) ||
        (obligation.peerTrustDomain &&
          peer.trustDomain !== obligation.peerTrustDomain)
      ) {
        continue;
      }
      try {
        const signature = JSON.parse(approval.signatureJson) as { kid?: unknown };
        if (signature.kid !== peer.fingerprint) continue;
      } catch {
        continue;
      }
      if (seen.has(approval.reviewerId)) continue;
      seen.add(approval.reviewerId);
      qualifying.push(approval);
    }
    return qualifying;
  }

  private expireObligation(obligation: ObligationRecord, now: string): void {
    this.options.store.transaction(() => {
      this.options.store.updateObligation(obligation.id, { state: "expired" });
      for (const sibling of this.options.store
        .listObligations({
          runId: obligation.runId,
          milestoneId: obligation.milestoneId,
          states: ["pending", "dispatched", "dispatch_failed", "satisfied"],
        })
        .filter(
          (candidate) =>
            candidate.id !== obligation.id &&
            candidate.snapshotDigest === obligation.snapshotDigest &&
            candidate.attempt === obligation.attempt,
        )) {
        this.options.store.updateObligation(sibling.id, { state: "expired" });
      }
      const milestone = this.options.store.getMilestone(
        obligation.runId,
        obligation.milestoneId,
      );
      if (
        milestone?.state === "awaiting_review" &&
        milestone.attempt === obligation.attempt &&
        milestone.snapshotDigest === obligation.snapshotDigest
      ) {
        this.options.store.upsertMilestone({
          ...milestone,
          state: "rejected",
          updatedAt: now,
        });
      }
      this.syncRunStatus(obligation.runId, now);
    });
    this.emit(obligation.runId, "review.expired", {
      obligationId: obligation.id,
      milestoneId: obligation.milestoneId,
    });
  }

  private syncRunStatus(runId: string, now: string): void {
    const run = this.options.store.getRun(runId);
    if (!run || run.status === "cancelled" || run.status === "failed" || run.status === "completed") {
      return;
    }
    const blocked = this.options.store
      .listObligations({
        runId,
        states: ["pending", "dispatched", "dispatch_failed"],
      })
      .some((obligation) => {
        const milestone = this.options.store.getMilestone(runId, obligation.milestoneId);
        return (
          milestone?.state === "awaiting_review" &&
          milestone.snapshotDigest === obligation.snapshotDigest &&
          milestone.attempt === obligation.attempt
        );
      });
    this.options.store.setRunStatus(runId, blocked ? "blocked" : "active", now);
  }

  private requireRun(runId: string): RunRecord {
    const run = this.options.store.getRun(runId);
    if (!run) throw new KernelError("E_INVALID_RESULT", `unknown run ${runId}`);
    return run;
  }

  private requireLiveRun(runId: string): RunRecord {
    const run = this.requireRun(runId);
    if (run.status !== "active" && run.status !== "blocked") {
      throw new KernelError("E_DENIED", `run ${runId} is ${run.status}`);
    }
    return run;
  }

  private emit(runId: string, type: string, data: Record<string, unknown>): void {
    const at = this.clock.nowIso();
    this.options.store.appendEvent({ at, runId, type, data });
    try {
      this.options.observations?.emit({
        type,
        at,
        extensionId: "kernel.gate",
        runId,
        data,
      });
    } catch {
      // Observability is non-authoritative: a sink failure cannot change gate state.
    }
  }
}

export function parsePolicyDecision(value: unknown): PolicyDecision | null {
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;
  const kind = record.kind;
  if (record.reason !== undefined && typeof record.reason !== "string") return null;
  if (kind === "allow") {
    return typeof record.reason === "string"
      ? { kind: "allow", reason: record.reason }
      : { kind: "allow" };
  }
  if (kind === "deny") {
    if (typeof record.reason !== "string" || record.reason.length === 0) return null;
    if (record.code !== undefined && typeof record.code !== "string") return null;
    return {
      kind: "deny",
      reason: record.reason,
      code: typeof record.code === "string" ? record.code : undefined,
    };
  }
  if (kind === "defer") {
    const obligation = record.obligation;
    if (!obligation || typeof obligation !== "object") return null;
    const o = obligation as Record<string, unknown>;
    if (o.kind !== "independent-review") return null;
    if (o.role !== "reviewer") return null;
    if (
      typeof o.count !== "number" ||
      !Number.isInteger(o.count) ||
      o.count !== 1
    ) {
      return null;
    }
    if (
      !Array.isArray(o.excludeRoles) ||
      !o.excludeRoles.every((role) => typeof role === "string") ||
      !o.excludeRoles.includes("worker")
    ) {
      return null;
    }
    if (
      !Array.isArray(o.evidence) ||
      !o.evidence.every((item) => typeof item === "string")
    ) {
      return null;
    }
    if (
      o.expiresInMs !== undefined &&
      (typeof o.expiresInMs !== "number" ||
        !Number.isFinite(o.expiresInMs) ||
        o.expiresInMs <= 0 ||
        o.expiresInMs > 60 * 60_000)
    ) {
      return null;
    }
    if (o.peerTrustDomain !== undefined &&
        (typeof o.peerTrustDomain !== "string" || o.peerTrustDomain.length === 0)) {
      return null;
    }
    return {
      kind: "defer",
      reason: typeof record.reason === "string" ? record.reason : undefined,
      obligation: {
        kind: "independent-review",
        role: "reviewer",
        count: o.count,
        excludeRoles: o.excludeRoles as string[],
        evidence: o.evidence as string[],
        peerTrustDomain:
          typeof o.peerTrustDomain === "string" ? o.peerTrustDomain : undefined,
        expiresInMs:
          typeof o.expiresInMs === "number" &&
          o.expiresInMs > 0 &&
          o.expiresInMs <= 60 * 60_000
            ? o.expiresInMs
            : undefined,
      },
    };
  }
  return null;
}

/** Exposed for tests: the digest of a set of file references. */
export function snapshotContentDigest(files: SnapshotRef["files"]): string {
  return digestOf({ files });
}
