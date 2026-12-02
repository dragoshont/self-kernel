import { mkdirSync } from "node:fs";
import { join } from "node:path";
import type {
  ActivationTrigger,
  ObservationEvent,
  SignedReviewResult,
  ToolActionOutcome,
  ToolActionRequest,
  ToolPolicyRequest,
} from "@self/contracts";
import { ArtifactStore } from "./artifacts.js";
import { newId, systemClock, type Clock } from "./clock.js";
import { KernelError, policyFailureAction } from "./errors.js";
import {
  ReviewGate,
  parsePolicyDecision,
  type AdvanceResult,
  type ProposalResult,
  type ReviewSubmissionResult,
} from "./gate.js";
import { ExtensionHost } from "./host.js";
import { Store, type RunRecord } from "./store.js";
import type {
  ArtifactPort,
  CapabilityPolicy,
  KernelModule,
  ObservationSink,
  ProcessRegistration,
  RegistrationResult,
  ReviewPort,
} from "./types.js";

export interface ToolExecutionContext {
  signal?: AbortSignal;
}

export type ToolExecutor = (
  action: ToolActionRequest,
  run: RunRecord,
  context: ToolExecutionContext,
) => Promise<ToolActionOutcome>;

export interface KernelOptions {
  kernelId: string;
  stateDir: string;
  /** Optional for local/no-review profiles; a defer fails dispatch rather than silently approves. */
  review?: ReviewPort;
  artifacts?: ArtifactPort;
  clock?: Clock;
  capabilityPolicy?: CapabilityPolicy;
  reviewerIds?: string[];
  trustDomain?: string;
  peerId?: string;
  peers?: {
    discover(): Promise<import("@self/contracts").PeerCandidate[]>;
    connect(peerId: string): Promise<import("@self/contracts").PeerConnectionInfo>;
  };
  observations?: ObservationSink;
  workspaceRoot?: string;
  workerSpiffeId?: string;
  reviewTtlMs?: number;
  toolExecutor?: ToolExecutor;
}

export interface CreateRunInput {
  runId?: string;
  workerKernelId: string;
  workerIdentity: string;
  roles: string[];
  data?: Record<string, unknown>;
}

/**
 * Out-of-band reviewer authority installed by the trusted local host operator.
 * The fingerprint must be the same key identifier verified by ReviewPort.
 * This record does not verify a signature, authenticate a network peer, or
 * establish that the submitted key belongs to the claimed identity.
 */
export interface ReviewerPairing {
  peerId: string;
  spiffeId: string;
  fingerprint: string;
  roles: string[];
  trustDomain: string;
}

/**
 * Kernel facade. It owns durable state and the protected transition; policy and
 * service behaviour lives behind ports and modules.
 */
export class Kernel {
  readonly store: Store;
  readonly host: ExtensionHost;
  readonly gate: ReviewGate;
  readonly artifacts: ArtifactPort;
  readonly kernelId: string;
  private readonly clock: Clock;
  private readonly observations?: ObservationSink;
  private readonly toolLocks = new Map<string, Promise<void>>();
  private readonly toolExecutor?: ToolExecutor;
  private closePromise?: Promise<void>;

  private constructor(
    options: KernelOptions & { review: ReviewPort },
    store: Store,
    artifacts: ArtifactPort,
    clock: Clock,
  ) {
    this.kernelId = options.kernelId;
    this.store = store;
    this.artifacts = artifacts;
    this.clock = clock;
    this.observations = options.observations;
    this.toolExecutor = options.toolExecutor;
    this.host = new ExtensionHost({
      kernelId: options.kernelId,
      store,
      artifacts,
      review: options.review,
      clock,
      observations: options.observations,
      capabilityPolicy: options.capabilityPolicy,
      workspaceRoot: options.workspaceRoot,
      reviewerIds: options.reviewerIds,
      trustDomain: options.trustDomain,
      peerId: options.peerId,
      peers: options.peers,
    });
    this.gate = new ReviewGate({
      kernelId: options.kernelId,
      store,
      artifacts,
      host: this.host,
      review: options.review,
      clock,
      workerSpiffeId: options.workerSpiffeId,
      reviewTtlMs: options.reviewTtlMs,
      observations: options.observations,
    });
  }

  static open(options: KernelOptions): Kernel {
    mkdirSync(options.stateDir, { recursive: true });
    const store = Store.open(join(options.stateDir, "kernel.db"));
    const artifacts =
      options.artifacts ??
      new ArtifactStore({ root: join(options.stateDir, "artifacts") });
    const clock = options.clock ?? systemClock;
    const normalized = {
      ...options,
      review:
        options.review ??
        ({
          async requestReview() {
            throw new KernelError(
              "E_NOT_ACTIVE",
              "no review service is configured for this kernel profile",
            );
          },
          async verifyResult() {
            throw new KernelError(
              "E_NOT_ACTIVE",
              "no review service is configured for this kernel profile",
            );
          },
        } satisfies ReviewPort),
    };
    return new Kernel(normalized, store, artifacts, clock);
  }

  /**
   * Pin an out-of-band verified reviewer for a trusted ReviewPort. This is a
   * local administrative API, not an extension service or a discovery API.
   * An identical active pin is idempotent. Revoked identities cannot be
   * re-paired here: doing so could revive approvals made before revocation.
   */
  pairReviewer(input: ReviewerPairing): void {
    const invalid = () => new KernelError("E_UNAUTHORIZED_PEER", "invalid reviewer pairing");
    if (!input || typeof input !== "object") throw invalid();
    const { peerId, spiffeId, fingerprint, trustDomain } = input;
    if (
      typeof peerId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(peerId) ||
      typeof trustDomain !== "string" || trustDomain.length > 253 ||
      !trustDomain.split(".").every((label) => label.length > 0 && label.length <= 63 &&
        /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label)) ||
      typeof spiffeId !== "string" || spiffeId !== `spiffe://${trustDomain}/kernel/${peerId}` ||
      typeof fingerprint !== "string" || !/^[a-f0-9]{64}$/u.test(fingerprint) ||
      !Array.isArray(input.roles) || input.roles.length === 0 || input.roles.length > 32
    ) throw invalid();
    const roles = Array.from(input.roles);
    if (roles.some((role) => typeof role !== "string" || !/^[A-Za-z0-9._-]{1,128}$/u.test(role)) ||
        new Set(roles).size !== roles.length || !roles.includes("reviewer")) throw invalid();
    roles.sort();
    if (this.store.isPeerIdentityRetired(peerId)) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "legacy reviewer identity retired; provision a fresh identity");
    }
    if (this.store.isPeerFingerprintRevoked(fingerprint)) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "revoked reviewer fingerprints cannot be paired again");
    }
    this.store.transaction(() => {
      const current = this.store.getPeer(peerId);
      if (current) {
        if (current.revokedAt) {
          throw new KernelError("E_UNAUTHORIZED_PEER", "revoked reviewer identities cannot be re-paired");
        }
        if (current.spiffeId !== spiffeId || current.fingerprint !== fingerprint || current.trustDomain !== trustDomain ||
            JSON.stringify([...current.roles].sort()) !== JSON.stringify(roles)) {
          throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer identity is already paired differently");
        }
        return;
      }
      if (this.store.listPeers().some((peer) => peer.peerId !== peerId && peer.fingerprint === fingerprint)) {
        throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer fingerprint is already paired to another identity");
      }
      this.store.upsertPeer({ peerId, spiffeId, fingerprint, roles, trustDomain, pairedAt: this.clock.nowIso() });
    });
  }

  /** Revoke an active pairing. Existing approvals are rechecked before advance. */
  revokeReviewer(peerId: string): void {
    this.store.transaction(() => {
      const current = this.store.getPeer(peerId);
      if (!current || current.revokedAt || !current.roles.includes("reviewer")) {
        throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer is not actively paired");
      }
      this.store.revokePeer(peerId, this.clock.nowIso());
    });
  }

  createRun(input: CreateRunInput): RunRecord {
    const runId = input.runId ?? newId("run");
    const existing = this.store.getRun(runId);
    if (existing) {
      this.host.setCurrentRun(runId);
      return existing;
    }
    const now = this.clock.nowIso();
    this.host.setCurrentRun(runId);
    const run: RunRecord = {
      runId,
      status: "active",
      workerKernelId: input.workerKernelId,
      workerIdentity: input.workerIdentity,
      workerRoles: input.roles,
      createdAt: now,
      updatedAt: now,
      data: input.data ?? {},
    };
    this.store.createRun(run);
    this.emit(runId, "run.created", {
      workerKernelId: input.workerKernelId,
      roles: input.roles,
    });
    return run;
  }

  registerModule(module: KernelModule): RegistrationResult {
    return this.host.registerModule(module);
  }

  registerProcess(registration: ProcessRegistration): RegistrationResult {
    return this.host.registerProcess(registration);
  }

  activateAll(trigger?: ActivationTrigger): Promise<{
    activated: string[];
    failed: Array<{ extensionId: string; error: string }>;
  }> {
    return this.host.activateAll(trigger);
  }

  async proposeMilestone(input: {
    runId: string;
    milestoneId: string;
    sourceDir: string;
    exclude?: string[];
    context?: Record<string, unknown>;
  }): Promise<ProposalResult> {
    return this.gate.proposeMilestone(input);
  }

  /** Re-propose the same milestone after an edit: a new attempt and snapshot. */
  async recordEdit(input: {
    runId: string;
    milestoneId: string;
    sourceDir: string;
    exclude?: string[];
    context?: Record<string, unknown>;
  }): Promise<ProposalResult> {
    return this.gate.proposeMilestone(input);
  }

  submitReview(signed: SignedReviewResult): Promise<ReviewSubmissionResult> {
    return this.gate.submitReview(signed);
  }

  /**
   * Protected tool action. Policy modules run BEFORE the effect; a denial means
   * the executor is never called and no effect is recorded. An aborted
   * `signal` cancels the attempt the same way: no effect, no orphaned call.
   */
  async executeTool(input: {
    runId: string;
    action: ToolActionRequest;
    context?: Record<string, unknown>;
    signal?: AbortSignal;
  }): Promise<ToolActionOutcome> {
    const action = structuredClone(input.action);
    const key = `tool:${input.runId}:${action.actionId}`;
    return this.withToolLock(key, () => this.executeToolUnlocked({ ...input, action }));
  }

  private async executeToolUnlocked(input: {
    runId: string;
    action: ToolActionRequest;
    context?: Record<string, unknown>;
    signal?: AbortSignal;
  }): Promise<ToolActionOutcome> {
    const run = this.store.getRun(input.runId);
    if (!run) throw new KernelError("E_INVALID_RESULT", `unknown run ${input.runId}`);
    if (
      run.status === "cancelled" ||
      run.status === "failed" ||
      run.status === "completed"
    ) {
      throw new KernelError("E_DENIED", `run ${run.runId} is ${run.status}`);
    }
    if (input.signal?.aborted) {
      return this.recordToolCancellation(
        run,
        input.action,
        input.signal.reason instanceof Error
          ? input.signal.reason.message
          : "aborted before authorization",
      );
    }
    const key = `tool:${run.runId}:${input.action.actionId}`;
    const existing = this.store.getTransition(key);
    if (existing) {
      return {
        ...(existing.data.outcome as ToolActionOutcome),
        alreadyApplied: true,
      };
    }

    const providers = this.host.listRegisteredProviders("policy.evaluate.v1");
    for (const provider of providers) {
      if (provider.state !== "active") {
        try {
          await this.host.activate(provider.extensionId);
        } catch {
          // handled below
        }
      }
    }

    if (this.store.getRun(run.runId)?.status === "cancelled") {
      return this.recordToolCancellation(run, input.action, "run cancelled before policy evaluation");
    }
    for (const provider of this.host.listRegisteredProviders("policy.evaluate.v1")) {
      const { extensionId, manifest } = provider;
      if (manifest.classification !== "authorization") continue;
      if (provider.state !== "active") {
        if (manifest.failure.crash === "deny" ||
            (provider.protocolFailure && manifest.failure.protocolError === "deny")) {
          return this.recordToolDenial(
            run,
            input.action,
            `policy_unavailable:${extensionId}`,
          );
        }
        continue;
      }

      const request: ToolPolicyRequest = {
        kind: "tool",
        runId: run.runId,
        action: input.action,
        worker: {
          kernelId: run.workerKernelId,
          identity: run.workerIdentity,
          roles: run.workerRoles,
        },
        context: input.context ?? {},
      };

      try {
        const raw = await this.host.invoke(
          extensionId,
          "policy.evaluate.v1",
          request,
          {
            runId: run.runId,
            timeoutMs: manifest.limits.decisionTimeoutMs,
            idempotencyKey: `tool-policy:${key}:${extensionId}`,
            signal: input.signal,
          },
        );
        const decision = parsePolicyDecision(raw);
        if (!decision) {
          const failureAction = manifest.failure.protocolError ?? manifest.failure.crash;
          if (failureAction === "deny") {
            return this.recordToolDenial(
              run,
              input.action,
              `invalid_decision:${extensionId}`,
            );
          }
          continue;
        }
        if (decision.kind === "deny") {
          return this.recordToolDenial(run, input.action, decision.reason);
        }
        if (decision.kind === "defer") {
          return this.recordToolDenial(
            run,
            input.action,
            "tool actions cannot be deferred in contract 0.1",
          );
        }
      } catch (error) {
        const code = error instanceof KernelError ? error.code : "E_PROTOCOL";
        if (code === "E_CANCELLED") {
          // Cancellation is not a policy denial: the idempotency key is not
          // consumed, so the caller may retry with a new action.
          return this.recordToolCancellation(
            run,
            input.action,
            `cancelled during ${extensionId}: ${
              error instanceof Error ? error.message : String(error)
            }`,
          );
        }
        const failureAction = policyFailureAction(manifest.failure, code);
        if (failureAction === "deny") {
          return this.recordToolDenial(
            run,
            input.action,
            `policy_failure:${extensionId}:${code}`,
          );
        }
      }
    }

    // Last gate before the effect: an abort after authorization must still leave
    // the world unchanged.
    const currentRun = this.store.getRun(run.runId);
    if (input.signal?.aborted || currentRun?.status === "cancelled") {
      return this.recordToolCancellation(
        run,
        input.action,
        "cancelled after authorization, before the effect",
      );
    }
    if (!currentRun || currentRun.status === "failed" || currentRun.status === "completed") {
      return this.recordToolDenial(run, input.action, "run is no longer live");
    }

    const outcome: ToolActionOutcome = this.toolExecutor
      ? await this.toolExecutor(input.action, currentRun, { signal: input.signal })
      : {
          actionId: input.action.actionId,
          status: "succeeded",
          detail: "recorded by kernel (no executor configured)",
        };

    const now = this.clock.nowIso();
    const inserted = this.store.insertTransition({
      idempotencyKey: key,
      runId: run.runId,
      milestoneId: `tool:${input.action.actionId}`,
      fromState: "authorized",
      toState: "applied",
      appliedAt: now,
      data: { outcome },
    });
    if (!inserted.inserted) {
      return {
        ...(inserted.existing?.data.outcome as ToolActionOutcome),
        alreadyApplied: true,
      };
    }
    this.emit(run.runId, "tool.effect", {
      actionId: input.action.actionId,
      kind: input.action.kind,
      status: outcome.status,
    });
    // Post-effect observers are outside the authority boundary. Their failures
    // cannot veto, mutate, replay or remove the recorded transition.
    await this.host.observeToolOutcome(input.action, outcome);
    return outcome;
  }

  advance(runId: string, milestoneId: string): Promise<AdvanceResult> {
    return this.gate.advance(runId, milestoneId);
  }

  retryDispatch(runId: string, milestoneId: string) {
    return this.gate.retryDispatch(runId, milestoneId);
  }

  status(runId: string, milestoneId: string) {
    return this.gate.status(runId, milestoneId);
  }

  cancelRun(runId: string, reason = "cancelled"): void {
    const run = this.store.getRun(runId);
    if (!run) throw new KernelError("E_INVALID_RESULT", `unknown run ${runId}`);
    this.store.setRunStatus(runId, "cancelled", this.clock.nowIso());
    this.host.cancelRun(runId, reason);
    this.emit(runId, "run.cancelled", { reason });
  }

  events(runId?: string) {
    return this.store.listEvents({ runId });
  }

  async close(): Promise<void> {
    // The first close owns the teardown; concurrent closes join the same
    // promise. host.shutdown() joins activations in flight and stops every
    // transport, so nothing can touch the store once it closes below.
    this.closePromise ??= (async () => {
      await this.host.shutdown();
      this.store.close();
    })();
    return this.closePromise;
  }

  private async withToolLock<T>(
    key: string,
    work: () => Promise<T>,
  ): Promise<T> {
    // Reserve before awaiting the predecessor so concurrent callers cannot both
    // observe an unlocked map. Calls for the same action ID serialize; different
    // action IDs remain independent. A restart relies on the durable transition
    // record checked by the work function.
    const predecessor = this.toolLocks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.toolLocks.set(key, current);
    try {
      await predecessor;
      return await work();
    } finally {
      release();
      if (this.toolLocks.get(key) === current) this.toolLocks.delete(key);
    }
  }

  private recordToolCancellation(
    run: RunRecord,
    action: ToolActionRequest,
    reason: string,
  ): ToolActionOutcome {
    this.emit(run.runId, "tool.cancelled", {
      actionId: action.actionId,
      kind: action.kind,
      reason,
    });
    return { actionId: action.actionId, status: "cancelled", detail: reason };
  }

  private recordToolDenial(
    run: RunRecord,
    action: ToolActionRequest,
    reason: string,
  ): ToolActionOutcome {
    this.emit(run.runId, "tool.denied", {
      actionId: action.actionId,
      kind: action.kind,
      reason,
    });
    return { actionId: action.actionId, status: "denied", detail: reason };
  }

  private emit(runId: string, type: string, data: Record<string, unknown>): void {
    const at = this.clock.nowIso();
    this.store.appendEvent({ at, runId, type, data });
    try {
      this.observations?.emit({
        type,
        at,
        extensionId: "kernel",
        runId,
        data,
      });
    } catch {
      // A sink failure must never veto, throw into or replay a protected action.
    }
  }
}

export type { ObservationEvent };
