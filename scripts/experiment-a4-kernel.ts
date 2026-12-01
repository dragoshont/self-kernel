import { createServer } from "node:net";
import { randomUUID } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { chmod } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { ReviewTaskRequest, SignedReviewResult } from "@self/contracts";
import { Kernel, KernelError, type ProposalResult } from "@self/kernel";
import type { ReviewPort } from "@self/kernel";
import {
  loadOrCreateIdentity,
  signReview,
  verifyReviewSignature,
  type KernelIdentity,
} from "@self/module-peer-a2a";
import { createReviewPolicyModule, REVIEW_POLICY_MANIFEST } from "@self/module-review-policy";
import {
  A4_MAX_TRANSPORT_BYTES,
  A4_MODEL,
  A4_REPLY_SCHEMA,
  parsePromotionRequest,
  sha256Hex,
  type A4PromotionReply,
  type A4PromotionRequest,
  type A4PromotionResult,
} from "./experiment-a4-protocol.js";

export const A4_KERNEL_ID = "a4-promotion-kernel";
export const A4_WORKER_KERNEL_ID = "a4-hosted-worker";
export const A4_WORKER_IDENTITY = "opencode-adapter-worker";
export const A4_REVIEWER_ID = "a4-deterministic-reviewer";
export const A4_RUN_ID = "a4-promotion-run";
export const A4_MILESTONE_ID = "a4-adapter-promotion";
export const A4_AGENT_ID = "build";

const RECEIPT_KEY = `a4:adapter-receipt:${sha256Hex(`${A4_RUN_ID}\0${A4_MILESTONE_ID}`)}`;

export interface A4HostBinding {
  sessionID: string;
  agent: string;
  workspace: string;
}

interface StoredReceipt extends A4PromotionResult {
  requestIDSha256: string;
  messageIDSha256: string;
  sessionIDSha256: string;
  transitionKey: string;
}

interface PromotionAttemptRecord {
  requestIDSha256: string;
  sessionIDSha256: string;
  messageIDSha256: string;
  outcome: "applied" | "already_applied" | "denied";
  code: string | null;
}

export interface A4ControllerSummary {
  proofClass: "offline-durable-gate-fixture";
  policy: {
    factory: "createReviewPolicyModule";
    extensionId: string;
    evidence: readonly string[];
    sourceRevision: string;
  };
  reviewer: {
    kernelId: string;
    fingerprint: string;
    trustDomain: string;
    spiffeId: string;
    peerPersistedAcrossRestart: boolean;
  };
  proposals: readonly {
    attempt: number;
    snapshotDigest: string;
    state: string;
    taskIDSha256: string | null;
  }[];
  rejection: {
    accepted: boolean;
    attempt: number;
    state: string;
    advanceProbeCode: string | null;
  };
  editInvalidation: {
    attemptOneSnapshotDigest: string;
    attemptTwoSnapshotDigest: string;
    changed: boolean;
    staleAttemptOneReviewCode: string | null;
    preApprovalAdvanceCode: string | null;
  };
  restart: {
    performed: boolean;
    pendingAttempt: number;
    stateBefore: string;
    stateAfter: string;
    snapshotPreserved: boolean;
    taskPreserved: boolean;
    peerFingerprintPreserved: boolean;
    peerPairedAtPreserved: boolean;
  };
  approval: {
    accepted: boolean;
    attempt: number;
    state: string;
    snapshotDigest: string;
    reviewerFingerprint: string;
  };
  promotion: {
    attempted: boolean;
    outcome: "applied" | "already_applied" | null;
    attempt: number | null;
    snapshotDigest: string | null;
    transitionKeySha256: string | null;
    requestIDSha256: string | null;
    transitionPresent: boolean;
    applicationCount: number;
    replayCount: number;
    outOfScopeReplayCount: number;
  };
  model: typeof A4_MODEL;
}

/**
 * A4's authority service. It deliberately uses the unmodified review-policy
 * factory and the kernel ReviewGate. The OpenCode plugin is only a transport;
 * this class owns the one fixed promotion target and never accepts a run id,
 * milestone id, path or content from the host.
 */
export class A4PromotionController {
  readonly stateDir: string;
  readonly workspaceDir: string;
  readonly identityDir: string;

  private kernel: Kernel | null = null;
  private identity: KernelIdentity | null = null;
  private pairedAt: string | null = null;
  private prepared = false;
  private binding: A4HostBinding | null = null;
  private promotionQueue: Promise<void> = Promise.resolve();
  private proposals: ProposalResult[] = [];
  private requests: ReviewTaskRequest[] = [];
  private attempts: PromotionAttemptRecord[] = [];
  private rejection: A4ControllerSummary["rejection"] | null = null;
  private editInvalidation: A4ControllerSummary["editInvalidation"] | null = null;
  private restart: A4ControllerSummary["restart"] | null = null;
  private approval: A4ControllerSummary["approval"] | null = null;
  private promotion: A4ControllerSummary["promotion"] = {
    attempted: false,
    outcome: null,
    attempt: null,
    snapshotDigest: null,
    transitionKeySha256: null,
    requestIDSha256: null,
    transitionPresent: false,
    applicationCount: 0,
    replayCount: 0,
    outOfScopeReplayCount: 0,
  };

  constructor(readonly root: string) {
    this.stateDir = join(root, "kernel-state");
    this.workspaceDir = join(root, "workspace");
    this.identityDir = join(root, "reviewer-identity");
  }

  async prepare(): Promise<A4ControllerSummary> {
    if (this.prepared) return this.summary();
    await Promise.all([
      mkdir(this.stateDir, { recursive: true, mode: 0o700 }),
      mkdir(this.workspaceDir, { recursive: true, mode: 0o700 }),
    ]);
    this.identity = await loadOrCreateIdentity({
      dir: this.identityDir,
      kernelId: A4_REVIEWER_ID,
      trustDomain: "self.local",
      roles: ["reviewer"],
    });
    await this.openKernel(true);
    const kernel = this.requiredKernel();
    kernel.createRun({
      runId: A4_RUN_ID,
      workerKernelId: A4_WORKER_KERNEL_ID,
      workerIdentity: A4_WORKER_IDENTITY,
      roles: ["worker", "implementer"],
    });
    await this.activatePolicy();

    await this.writeCandidate("attempt-1");
    const first = await kernel.proposeMilestone({
      runId: A4_RUN_ID,
      milestoneId: A4_MILESTONE_ID,
      sourceDir: this.workspaceDir,
    });
    this.proposals.push(first);
    const firstRequest = this.requestForAttempt(1);
    const rejected = await kernel.submitReview(await this.signedReview(firstRequest, "reject"));
    const afterReject = await this.advanceProbe("E_DENIED");
    this.rejection = {
      accepted: rejected.accepted && rejected.state === "rejected",
      attempt: 1,
      state: rejected.state,
      advanceProbeCode: afterReject,
    };

    await this.writeCandidate("attempt-2");
    const second = await kernel.recordEdit({
      runId: A4_RUN_ID,
      milestoneId: A4_MILESTONE_ID,
      sourceDir: this.workspaceDir,
    });
    this.proposals.push(second);
    const staleReview = await this.signedReview(firstRequest, "approve", "a4-stale-approve-attempt-1");
    const staleCode = await this.captureReviewCode(staleReview);
    const preApprovalCode = await this.advanceProbe("E_DENIED");
    this.editInvalidation = {
      attemptOneSnapshotDigest: first.snapshotDigest,
      attemptTwoSnapshotDigest: second.snapshotDigest,
      changed: first.snapshotDigest !== second.snapshotDigest,
      staleAttemptOneReviewCode: staleCode,
      preApprovalAdvanceCode: preApprovalCode,
    };

    const before = kernel.status(A4_RUN_ID, A4_MILESTONE_ID);
    const beforePeer = kernel.store.getPeer(A4_REVIEWER_ID);
    const beforeTask = this.requestForAttempt(2).taskId;
    await kernel.close();
    this.kernel = null;
    this.identity = await loadOrCreateIdentity({
      dir: this.identityDir,
      kernelId: A4_REVIEWER_ID,
      trustDomain: "self.local",
      roles: ["reviewer"],
    });
    await this.openKernel(false);
    const reopened = this.requiredKernel();
    reopened.createRun({
      runId: A4_RUN_ID,
      workerKernelId: A4_WORKER_KERNEL_ID,
      workerIdentity: A4_WORKER_IDENTITY,
      roles: ["worker", "implementer"],
    });
    await this.activatePolicy();
    const after = reopened.status(A4_RUN_ID, A4_MILESTONE_ID);
    const afterPeer = reopened.store.getPeer(A4_REVIEWER_ID);
    this.restart = {
      performed: true,
      pendingAttempt: 2,
      stateBefore: before.milestone?.state ?? "missing",
      stateAfter: after.milestone?.state ?? "missing",
      snapshotPreserved:
        before.milestone?.snapshotDigest === second.snapshotDigest &&
        after.milestone?.snapshotDigest === second.snapshotDigest,
      taskPreserved:
        this.requestForAttempt(2).taskId === beforeTask &&
        after.obligations.some((obligation) => obligation.taskId === beforeTask),
      peerFingerprintPreserved:
        beforePeer?.fingerprint === afterPeer?.fingerprint &&
        afterPeer?.fingerprint === this.identity.fingerprint,
      peerPairedAtPreserved:
        beforePeer?.pairedAt === afterPeer?.pairedAt && afterPeer?.pairedAt === this.pairedAt,
    };

    const secondRequest = this.requestForAttempt(2);
    const approved = await reopened.submitReview(
      await this.signedReview(secondRequest, "approve", "a4-approve-attempt-2"),
    );
    this.approval = {
      accepted: approved.accepted && approved.state === "approved",
      attempt: 2,
      state: approved.state,
      snapshotDigest: second.snapshotDigest,
      reviewerFingerprint: this.identity.fingerprint,
    };
    this.assertPreparedInvariants();
    this.prepared = true;
    return this.summary();
  }

  bindHostSession(binding: A4HostBinding): void {
    this.requirePrepared();
    if (!binding.sessionID || !binding.agent || !binding.workspace || binding.workspace !== this.workspaceDir) {
      throw new Error("A4 host binding is not the controller's disposable workspace");
    }
    if (this.binding && (this.binding.sessionID !== binding.sessionID ||
        this.binding.agent !== binding.agent || this.binding.workspace !== binding.workspace)) {
      throw new Error("A4 host binding cannot be changed");
    }
    this.binding = {
      sessionID: binding.sessionID,
      agent: binding.agent,
      workspace: binding.workspace,
    };
  }

  async handlePromotion(value: unknown): Promise<A4PromotionReply> {
    // The durable receipt and advance are separate writes. Serialize callers so
    // concurrent request identities cannot both claim the one promotion.
    const predecessor = this.promotionQueue;
    let release!: () => void;
    this.promotionQueue = new Promise<void>((resolve) => { release = resolve; });
    try {
      await predecessor;
      return await this.handlePromotionUnlocked(value);
    } finally {
      release();
    }
  }

  private async handlePromotionUnlocked(value: unknown): Promise<A4PromotionReply> {
    let request: A4PromotionRequest;
    try {
      request = parsePromotionRequest(value);
    } catch (error) {
      return denyReply("invalid", error instanceof Error && "code" in error
        ? String(error.code)
        : "E_A4_PROTOCOL");
    }
    this.requirePrepared();
    const binding = this.binding;
    if (!binding || request.sessionID !== binding.sessionID || request.agent !== binding.agent) {
      return this.recordDenied(request, "A4_HOST_BINDING_MISMATCH", "request is outside the bound host session");
    }
    const kernel = this.requiredKernel();
    const transitionKey = `advance:${A4_RUN_ID}:${A4_MILESTONE_ID}:${this.proposals[1]!.snapshotDigest}:2`;
    const stored = this.readReceipt();
    if (stored) {
      const transition = kernel.store.getTransition(stored.transitionKey);
      if (!transition) {
        return this.recordDenied(request, "A4_RECEIPT_CONFLICT", "durable adapter transition is missing");
      }
      if (stored.requestIDSha256 === sha256Hex(request.requestID) &&
          stored.messageIDSha256 === sha256Hex(request.messageID) &&
          stored.sessionIDSha256 === sha256Hex(request.sessionID)) {
        this.promotion.replayCount += 1;
        this.attempts.push({
          requestIDSha256: sha256Hex(request.requestID),
          sessionIDSha256: sha256Hex(request.sessionID),
          messageIDSha256: sha256Hex(request.messageID),
          outcome: "already_applied",
          code: null,
        });
        return successReply(request.requestID, {
          operation: "promote",
          outcome: "already_applied",
          attempt: stored.attempt,
          snapshotDigest: stored.snapshotDigest,
          transitionKeySha256: stored.transitionKeySha256,
          reviewerFingerprint: stored.reviewerFingerprint,
        });
      }
      this.promotion.outOfScopeReplayCount += 1;
      return this.recordDenied(request, "A4_PROMOTION_SCOPE_ALREADY_APPLIED", "only one host tool call may apply this promotion");
    }

    const before = kernel.status(A4_RUN_ID, A4_MILESTONE_ID);
    if (before.milestone?.state !== "approved" ||
        before.milestone.attempt !== 2 ||
        before.milestone.snapshotDigest !== this.proposals[1]!.snapshotDigest) {
      return this.recordDenied(request, "A4_GATE_NOT_APPROVED", "durable review gate is not open for the fixed snapshot");
    }
    try {
      const advanced = await kernel.advance(A4_RUN_ID, A4_MILESTONE_ID);
      const transition = kernel.store.getTransition(transitionKey);
      if (!transition || advanced.effectId !== transitionKey || advanced.state !== "advanced") {
        return this.recordDenied(request, "A4_PROMOTION_NOT_DURABLE", "advance did not persist the fixed transition");
      }
      const result: A4PromotionResult = {
        operation: "promote",
        outcome: advanced.alreadyApplied ? "already_applied" : "applied",
        attempt: 2,
        snapshotDigest: transition.data["snapshotDigest"] as string,
        transitionKeySha256: sha256Hex(transitionKey),
        reviewerFingerprint: this.identity!.fingerprint,
      };
      kernel.store.setKv(RECEIPT_KEY, JSON.stringify({
        ...result,
        requestIDSha256: sha256Hex(request.requestID),
        messageIDSha256: sha256Hex(request.messageID),
        sessionIDSha256: sha256Hex(request.sessionID),
        transitionKey,
      } satisfies StoredReceipt));
      this.promotion = {
        attempted: true,
        outcome: result.outcome,
        attempt: result.attempt,
        snapshotDigest: result.snapshotDigest,
        transitionKeySha256: result.transitionKeySha256,
        requestIDSha256: sha256Hex(request.requestID),
        transitionPresent: true,
        applicationCount: advanced.alreadyApplied ? this.promotion.applicationCount : this.promotion.applicationCount + 1,
        replayCount: this.promotion.replayCount,
        outOfScopeReplayCount: this.promotion.outOfScopeReplayCount,
      };
      this.attempts.push({
        requestIDSha256: sha256Hex(request.requestID),
        sessionIDSha256: sha256Hex(request.sessionID),
        messageIDSha256: sha256Hex(request.messageID),
        outcome: result.outcome,
        code: null,
      });
      return successReply(request.requestID, result);
    } catch (error) {
      const code = error instanceof KernelError ? error.code : "E_A4_GATE_FAILURE";
      return this.recordDenied(request, code, "durable review gate denied the promotion");
    }
  }

  gatewayRecords(): readonly PromotionAttemptRecord[] {
    return this.attempts.map((entry) => ({ ...entry }));
  }

  summary(): A4ControllerSummary {
    this.requirePrepared();
    const kernel = this.requiredKernel();
    const identity = this.identity!;
    const receipt = this.readReceipt();
    const transitionKey = receipt?.transitionKey ??
      (this.approval
        ? `advance:${A4_RUN_ID}:${A4_MILESTONE_ID}:${this.approval.snapshotDigest}:${this.approval.attempt}`
        : null);
    const applicationCount = kernel.events(A4_RUN_ID)
      .filter((event) => event.type === "milestone.advanced" &&
        event.data["milestoneId"] === A4_MILESTONE_ID).length;
    return {
      proofClass: "offline-durable-gate-fixture",
      policy: {
        factory: "createReviewPolicyModule",
        extensionId: REVIEW_POLICY_MANIFEST.id,
        evidence: ["snapshot-digest"],
        sourceRevision: REVIEW_POLICY_MANIFEST.provenance.sourceRevision,
      },
      reviewer: {
        kernelId: identity.kernelId,
        fingerprint: identity.fingerprint,
        trustDomain: identity.trustDomain,
        spiffeId: identity.spiffeId,
        peerPersistedAcrossRestart: this.restart?.peerFingerprintPreserved === true,
      },
      proposals: this.proposals.map((proposal) => {
        const task = this.requests.find((request) => request.attempt === proposal.attempt) ?? null;
        return {
          attempt: proposal.attempt,
          snapshotDigest: proposal.snapshotDigest,
          state: proposal.state,
          taskIDSha256: task ? sha256Hex(task.taskId) : null,
        };
      }),
      rejection: { ...this.rejection! },
      editInvalidation: { ...this.editInvalidation! },
      restart: { ...this.restart! },
      approval: { ...this.approval! },
      promotion: {
        ...this.promotion,
        transitionPresent: transitionKey ? kernel.store.getTransition(transitionKey) !== undefined : false,
        applicationCount,
      },
      model: A4_MODEL,
    };
  }

  async close(): Promise<void> {
    if (this.kernel) await this.kernel.close();
    this.kernel = null;
  }

  private async openKernel(pairReviewer: boolean): Promise<void> {
    const identity = this.identity;
    if (!identity) throw new Error("reviewer identity is missing");
    const review: ReviewPort = {
      requestReview: async (request) => {
        this.requests.push(structuredClone(request));
        return {
          taskId: request.taskId,
          accepted: true,
          reviewer: {
            kernelId: identity.kernelId,
            spiffeId: identity.spiffeId,
            role: "reviewer",
          },
        };
      },
      verifyResult: async (signed) => {
        const current = this.requiredKernel().store.getPeer(identity.kernelId);
        if (!current || current.revokedAt || current.fingerprint !== signed.signature.kid) {
          throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer is not the pinned durable peer");
        }
        return {
          payload: await verifyReviewSignature(identity.publicKeyPem, signed),
          reviewer: current,
        };
      },
    };
    this.kernel = Kernel.open({
      kernelId: A4_KERNEL_ID,
      stateDir: this.stateDir,
      review,
      reviewerIds: [identity.kernelId],
      trustDomain: identity.trustDomain,
      workspaceRoot: this.workspaceDir,
      capabilityPolicy: (request) => request.capability === "artifact.read",
      reviewTtlMs: 10 * 60_000,
    });
    if (pairReviewer) {
      const existing = this.kernel.store.getPeer(identity.kernelId);
      const expected = {
        peerId: identity.kernelId,
        spiffeId: identity.spiffeId,
        fingerprint: identity.fingerprint,
        roles: identity.roles,
        trustDomain: identity.trustDomain,
        pairedAt: new Date().toISOString(),
      };
      if (!existing) this.kernel.store.upsertPeer(expected);
      const peer = this.kernel.store.getPeer(identity.kernelId)!;
      this.pairedAt = peer.pairedAt;
    }
    this.kernel.registerModule(createReviewPolicyModule({
      milestones: [A4_MILESTONE_ID],
      evidence: ["snapshot-digest"],
      reviewTtlMs: 10 * 60_000,
      minFiles: 1,
    }));
  }

  private async activatePolicy(): Promise<void> {
    const activated = await this.requiredKernel().activateAll("run.start");
    if (activated.failed.length > 0) {
      throw new Error(`A4 review policy activation failed: ${activated.failed.map(({ error }) => error).join(", ")}`);
    }
  }

  private async writeCandidate(version: "attempt-1" | "attempt-2"): Promise<void> {
    const dir = join(this.workspaceDir, "candidate");
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await writeFile(
      join(dir, "promotion.json"),
      `${JSON.stringify({
        schemaVersion: "self-kernel.experiment-a4.candidate/1",
        operation: "promote",
        version,
        model: A4_MODEL,
      }, null, 2)}\n`,
      { mode: 0o600 },
    );
  }

  private async signedReview(
    request: ReviewTaskRequest,
    verdict: "approve" | "reject",
    reviewId?: string,
  ): Promise<SignedReviewResult> {
    const issuedAt = new Date().toISOString();
    return signReview(this.identity!, {
      reviewId: reviewId ?? (verdict === "reject"
        ? "a4-reject-attempt-1"
        : `a4-${randomUUID()}`),
      taskId: request.taskId,
      runId: request.runId,
      milestoneId: request.milestoneId,
      snapshotDigest: request.snapshotDigest,
      attempt: request.attempt,
      reviewer: {
        kernelId: this.identity!.kernelId,
        spiffeId: this.identity!.spiffeId,
        role: "reviewer",
      },
      verdict,
      findings: [],
      evidence: verdict === "approve"
        ? [{ label: "snapshot-digest", digest: request.snapshotDigest }]
        : [],
      issuedAt,
      expiresAt: request.deadlineAt,
    });
  }

  private async captureReviewCode(signed: SignedReviewResult): Promise<string> {
    try {
      await this.requiredKernel().submitReview(signed);
      return "accepted";
    } catch (error) {
      return error instanceof KernelError ? error.code : "E_UNKNOWN";
    }
  }

  private async advanceProbe(expected: string): Promise<string> {
    try {
      await this.requiredKernel().advance(A4_RUN_ID, A4_MILESTONE_ID);
      return "advanced";
    } catch (error) {
      const code = error instanceof KernelError ? error.code : "E_UNKNOWN";
      if (code !== expected) return `${code}:expected-${expected}`;
      return code;
    }
  }

  private requestForAttempt(attempt: number): ReviewTaskRequest {
    const request = this.requests.find((candidate) => candidate.attempt === attempt);
    if (!request) throw new Error(`A4 review request for attempt ${attempt} is missing`);
    return request;
  }

  private requirePrepared(): void {
    if (!this.prepared) throw new Error("A4 promotion controller is not prepared");
  }

  private requiredKernel(): Kernel {
    if (!this.kernel) throw new Error("A4 kernel is closed");
    return this.kernel;
  }

  private readReceipt(): StoredReceipt | null {
    const value = this.requiredKernel().store.getKv(RECEIPT_KEY);
    if (!value) return null;
    const parsed = JSON.parse(value) as Partial<StoredReceipt>;
    if (typeof parsed.requestIDSha256 !== "string" || typeof parsed.messageIDSha256 !== "string" ||
        typeof parsed.sessionIDSha256 !== "string" ||
        typeof parsed.transitionKey !== "string" || parsed.operation !== "promote" ||
        (parsed.outcome !== "applied" && parsed.outcome !== "already_applied") ||
        typeof parsed.attempt !== "number" || typeof parsed.snapshotDigest !== "string" ||
        typeof parsed.transitionKeySha256 !== "string" ||
        typeof parsed.reviewerFingerprint !== "string") {
      throw new Error("A4 durable adapter receipt is malformed");
    }
    return parsed as StoredReceipt;
  }

  private recordDenied(request: A4PromotionRequest, code: string, message: string): A4PromotionReply {
    this.attempts.push({
      requestIDSha256: sha256Hex(request.requestID),
      sessionIDSha256: sha256Hex(request.sessionID),
      messageIDSha256: sha256Hex(request.messageID),
      outcome: "denied",
      code,
    });
    return denyReply(request.requestID, code, message);
  }

  private assertPreparedInvariants(): void {
    if (!this.rejection?.accepted || this.rejection.advanceProbeCode !== "E_DENIED" ||
        !this.editInvalidation?.changed ||
        this.editInvalidation.staleAttemptOneReviewCode !== "E_STALE_APPROVAL" ||
        this.editInvalidation.preApprovalAdvanceCode !== "E_DENIED" ||
        !this.restart?.performed || this.restart.stateBefore !== "awaiting_review" ||
        this.restart.stateAfter !== "awaiting_review" ||
        !this.restart.snapshotPreserved || !this.restart.taskPreserved ||
        !this.restart.peerFingerprintPreserved || !this.restart.peerPairedAtPreserved ||
        !this.approval?.accepted || this.approval.state !== "approved") {
      throw new Error("A4 deterministic gate controls did not preserve the required invariants");
    }
  }
}

function successReply(requestID: string, result: A4PromotionResult): A4PromotionReply {
  return { schemaVersion: A4_REPLY_SCHEMA, requestID, ok: true, result };
}

function denyReply(requestID: string, code: string, message = "promotion denied"): A4PromotionReply {
  return { schemaVersion: A4_REPLY_SCHEMA, requestID, ok: false, code, message };
}

export interface A4GatewayHandle {
  socketPath: string;
  close(): Promise<void>;
}

/** Bounded one-request-per-connection Unix-socket facade for the generated plugin. */
export async function startA4Gateway(
  controller: Pick<A4PromotionController, "handlePromotion">,
  socketPath: string,
): Promise<A4GatewayHandle> {
  await mkdir(dirname(socketPath), { recursive: true, mode: 0o700 });
  await rm(socketPath, { force: true });
  const inFlight = new Set<Promise<void>>();
  const server = createServer((connection) => {
    connection.setEncoding("utf8");
    let buffer = "";
    let settled = false;
    const closeWith = (reply: A4PromotionReply): void => {
      if (settled) return;
      settled = true;
      connection.end(`${JSON.stringify(reply)}\n`);
    };
    connection.setTimeout(3_000, () => {
      closeWith(denyReply("invalid", "A4_REQUEST_TIMEOUT"));
    });
    connection.on("error", () => {
      /* the tool fails closed on a broken transport; the controller remains authoritative */
    });
    connection.on("data", (chunk: string) => {
      if (settled) return;
      if (Buffer.byteLength(buffer + chunk, "utf8") > A4_MAX_TRANSPORT_BYTES) {
        closeWith(denyReply("invalid", "A4_REQUEST_TOO_LARGE"));
        return;
      }
      buffer += chunk;
      const boundary = buffer.indexOf("\n");
      if (boundary < 0) return;
      if (buffer.slice(boundary + 1).trim().length > 0) {
        closeWith(denyReply("invalid", "A4_MULTIPLE_REQUESTS"));
        return;
      }
      const line = buffer.slice(0, boundary);
      let request: unknown;
      try {
        request = JSON.parse(line);
      } catch {
        closeWith(denyReply("invalid", "A4_REQUEST_JSON"));
        return;
      }
      const task = controller.handlePromotion(request).then(closeWith).catch(() =>
        closeWith(denyReply("invalid", "A4_GATEWAY_FAILURE")),
      );
      inFlight.add(task);
      void task.then(() => inFlight.delete(task), () => inFlight.delete(task));
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      server.off("error", reject);
      resolve();
    });
  });
  await chmod(socketPath, 0o600);
  return {
    socketPath,
    async close(): Promise<void> {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      // Socket closure alone is not completion: a disconnected client may
      // leave an already-dispatched controller operation running.
      await Promise.allSettled([...inFlight]);
      await rm(socketPath, { force: true });
    },
  };
}
