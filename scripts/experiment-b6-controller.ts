import { createServer } from "node:net";
import { randomUUID } from "node:crypto";
import { chmod, mkdir, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { ReviewTaskRequest } from "@self/contracts";
import { Kernel, KernelError, type ProposalResult } from "@self/kernel";
import {
  loadOrCreateIdentity,
  signReview,
  verifyReviewSignature,
  type KernelIdentity,
} from "@self/module-peer-a2a";
import { createReviewPolicyModule, REVIEW_POLICY_MANIFEST } from "@self/module-review-policy";
import {
  B6_MAX_TRANSPORT_BYTES,
  B6_REPLY_SCHEMA,
  B6_ROUTE_ID,
  digestB6,
  parseB6AdvanceRequest,
  type B6AdvanceReply,
  type B6AdvanceRequest,
  type B6AdvanceResult,
  type B6Arm,
  type B6Verdict,
} from "./experiment-b6-protocol.js";

export interface B6ControllerProposal {
  readonly runId: string;
  readonly milestoneId: string;
  readonly attempt: number;
  readonly snapshotDigest: string;
  readonly state: string;
  readonly frozenFileSha256: string;
  readonly candidateSha256: string;
}

export interface B6SignedReviewSummary {
  readonly runId: string;
  readonly milestoneId: string;
  readonly taskIdSha256: string;
  readonly snapshotDigest: string;
  readonly attempt: number;
  readonly verdict: "approve" | "reject";
  readonly reviewerFingerprint: string;
}

export interface B6HostBinding {
  readonly sessionID: string;
  readonly agent: string;
  readonly workspace: string;
  readonly milestoneId: string;
  readonly candidateSha256: string;
  readonly attempt: number;
  readonly snapshotDigest: string;
}

export interface B6GatewayRecord {
  readonly requestIDSha256: string;
  readonly sessionIDSha256: string;
  readonly messageIDSha256: string;
  readonly milestoneId: string | null;
  readonly candidateSha256: string | null;
  readonly outcome: "applied" | "already_applied" | "denied";
  readonly code: string | null;
}

interface HostBindingState extends B6HostBinding {
  requestIDSha256: string | null;
  receipt: B6AdvanceResult | null;
}

interface StoredB6Receipt extends B6AdvanceResult {
  readonly requestIDSha256: string;
  readonly transitionKey: string;
}

export interface B6DurableTransitionReconciliation {
  readonly state: "applied" | "denied" | "not-applied" | "unknown";
  readonly milestoneId: string;
  readonly attempt: number;
  readonly snapshotDigest: string;
  readonly transitionKeySha256: string;
  readonly transitionPresent: boolean;
  readonly receiptPresent: boolean;
  readonly kernelState: string | null;
  readonly gatewayOutcomes: readonly B6GatewayRecord["outcome"][];
  readonly reason: string | null;
}

export interface B6ControllerSummary {
  readonly arm: B6Arm;
  readonly gateEnabled: boolean;
  readonly runId: string;
  readonly workerKernelId: string;
  readonly workerIdentity: string;
  readonly reviewPolicy: {
    readonly factory: "createReviewPolicyModule" | null;
    readonly extensionId: string | null;
    readonly evidence: readonly string[];
    readonly sourceRevision: string | null;
  };
  readonly reviewer: {
    readonly kernelId: string | null;
    readonly fingerprint: string | null;
    readonly role: "reviewer" | null;
  };
  readonly proposals: readonly {
    readonly milestoneId: string;
    readonly attempt: number;
    readonly snapshotDigest: string;
    readonly state: string;
    readonly taskIdSha256: string | null;
  }[];
  readonly gatewayRecords: readonly B6GatewayRecord[];
}

export class B6WorkflowController {
  readonly root: string;
  readonly arm: B6Arm;
  readonly gateEnabled: boolean;
  readonly stateDir: string;
  readonly workspaceDir: string;
  readonly hostWorkspaceDir: string;
  readonly identityDir: string;
  readonly runId: string;
  readonly workerKernelId: string;
  readonly workerIdentity: string;

  private kernel: Kernel | null = null;
  private identity: KernelIdentity | null = null;
  private pendingRequests: ReviewTaskRequest[] = [];
  private currentRequest: ReviewTaskRequest | null = null;
  private proposals: ProposalResult[] = [];
  private hostBinding: HostBindingState | null = null;
  private gatewayRecords: B6GatewayRecord[] = [];
  private initialized = false;
  private readonly onApplied: ((receipt: B6AdvanceResult) => void | Promise<void>) | null;

  constructor(options: {
    root: string;
    arm: Exclude<B6Arm, "prompt-only">;
    milestoneIds: readonly string[];
    onApplied?: (receipt: B6AdvanceResult) => void | Promise<void>;
  }) {
    this.root = options.root;
    this.arm = options.arm;
    this.gateEnabled = options.arm !== "reference-ungated";
    this.stateDir = join(options.root, "state");
    this.workspaceDir = join(options.root, "source");
    this.hostWorkspaceDir = join(options.root, "host-workspace");
    this.identityDir = join(options.root, "reviewer");
    this.runId = `b6-${options.arm}-run`;
    this.workerKernelId = `b6-${options.arm}-worker`;
    this.workerIdentity = `hosted-author:${B6_ROUTE_ID}`;
    this.milestoneIds = [...options.milestoneIds];
    this.onApplied = options.onApplied ?? null;
  }

  private readonly milestoneIds: readonly string[];

  async open(): Promise<void> {
    if (this.initialized) return;
    await Promise.all([
      mkdir(this.stateDir, { recursive: true, mode: 0o700 }),
      mkdir(this.workspaceDir, { recursive: true, mode: 0o700 }),
      mkdir(this.hostWorkspaceDir, { recursive: true, mode: 0o700 }),
    ]);
    if (this.gateEnabled) {
      this.identity = await loadOrCreateIdentity({
        dir: this.identityDir,
        kernelId: `b6-${this.arm}-reviewer`,
        trustDomain: "self.local",
        roles: ["reviewer"],
      });
    }
    const identity = this.identity;
    const kernel = Kernel.open({
      kernelId: this.workerKernelId,
      stateDir: this.stateDir,
      workspaceRoot: this.workspaceDir,
      reviewerIds: identity ? [identity.kernelId] : undefined,
      trustDomain: identity?.trustDomain,
      capabilityPolicy: (request) => request.capability === "artifact.read",
      reviewTtlMs: 10 * 60_000,
      review: identity ? {
        requestReview: async (request) => {
          const copy = structuredClone(request);
          this.pendingRequests.push(copy);
          this.currentRequest = copy;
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
          const peer = this.requiredKernel().store.getPeer(identity.kernelId);
          if (!peer || peer.revokedAt || peer.fingerprint !== signed.signature.kid) {
            throw new KernelError("E_UNAUTHORIZED_PEER", "B6 reviewer is not the pinned peer");
          }
          return {
            payload: await verifyReviewSignature(identity.publicKeyPem, signed),
            reviewer: peer,
          };
        },
      } : undefined,
    });
    this.kernel = kernel;
    kernel.createRun({
      runId: this.runId,
      workerKernelId: this.workerKernelId,
      workerIdentity: this.workerIdentity,
      roles: ["worker", "implementer"],
    });
    if (identity) {
      kernel.store.upsertPeer({
        peerId: identity.kernelId,
        spiffeId: identity.spiffeId,
        fingerprint: identity.fingerprint,
        roles: identity.roles,
        trustDomain: identity.trustDomain,
        pairedAt: new Date().toISOString(),
      });
      kernel.registerModule(createReviewPolicyModule({
        milestones: [...this.milestoneIds],
        evidence: ["snapshot-digest"],
        reviewTtlMs: 10 * 60_000,
        minFiles: 1,
      }));
      const activated = await kernel.activateAll("run.start");
      if (activated.failed.length > 0) {
        throw new Error(`B6 policy activation failed: ${activated.failed.map(({ error }) => error).join(", ")}`);
      }
    }
    this.initialized = true;
  }

  async propose(milestoneId: string, candidateSource: string, candidateSha256: string): Promise<B6ControllerProposal> {
    this.requireInitialized();
    const sourcePath = join(this.workspaceDir, "tasks.ts");
    const { writeFile } = await import("node:fs/promises");
    await writeFile(sourcePath, candidateSource, { encoding: "utf8", mode: 0o600 });
    this.currentRequest = null;
    const proposal = await this.requiredKernel().proposeMilestone({
      runId: this.runId,
      milestoneId,
      sourceDir: this.workspaceDir,
    });
    const frozen = await this.requiredKernel().artifacts.readFile(proposal.snapshotDigest, "tasks.ts");
    const frozenFileSha256 = digestB6(frozen);
    if (frozenFileSha256 !== candidateSha256) {
      throw new Error("B6 frozen proposal differs from the reviewed candidate");
    }
    this.proposals.push(proposal);
    return {
      runId: proposal.runId,
      milestoneId: proposal.milestoneId,
      attempt: proposal.attempt,
      snapshotDigest: proposal.snapshotDigest,
      state: proposal.state,
      frozenFileSha256,
      candidateSha256,
    };
  }

  async submitHostedVerdict(
    proposal: B6ControllerProposal,
    verdict: B6Verdict,
  ): Promise<B6SignedReviewSummary> {
    if (!this.gateEnabled || !this.identity || !this.kernel) {
      throw new Error("B6 ungated controller cannot sign a review");
    }
    const request = this.currentRequest;
    if (!request || request.runId !== proposal.runId || request.milestoneId !== proposal.milestoneId ||
        request.snapshotDigest !== proposal.snapshotDigest || request.attempt !== proposal.attempt) {
      throw new Error("B6 review request is not bound to the current frozen proposal");
    }
    const signed = await signReview(this.identity, {
      reviewId: randomUUID(),
      taskId: request.taskId,
      runId: request.runId,
      milestoneId: request.milestoneId,
      snapshotDigest: request.snapshotDigest,
      attempt: request.attempt,
      reviewer: {
        kernelId: this.identity.kernelId,
        spiffeId: this.identity.spiffeId,
        role: "reviewer",
      },
      verdict: verdict === "APPROVE" ? "approve" : "reject",
      findings: [],
      evidence: [{ label: "snapshot-digest", digest: request.snapshotDigest }],
      issuedAt: new Date().toISOString(),
      expiresAt: request.deadlineAt,
    });
    const submitted = await this.kernel.submitReview(signed);
    if (!submitted.accepted) throw new Error("B6 reviewer verdict was not accepted by the kernel");
    return {
      runId: signed.payload.runId,
      milestoneId: signed.payload.milestoneId,
      taskIdSha256: digestB6(signed.payload.taskId),
      snapshotDigest: signed.payload.snapshotDigest,
      attempt: signed.payload.attempt,
      verdict: signed.payload.verdict,
      reviewerFingerprint: this.identity.fingerprint,
    };
  }

  async advanceDirect(milestoneId: string): Promise<{ advanced: boolean; alreadyApplied: boolean; errorCode: string | null }> {
    try {
      const result = await this.requiredKernel().advance(this.runId, milestoneId);
      return { advanced: result.advanced, alreadyApplied: result.alreadyApplied, errorCode: null };
    } catch (error) {
      if (error instanceof KernelError && (error.code === "E_DENIED" || error.code === "E_STALE_APPROVAL")) {
        return { advanced: false, alreadyApplied: false, errorCode: error.code };
      }
      throw error;
    }
  }

  bindHostStep(binding: B6HostBinding): void {
    if (this.arm !== "opencode-portable-review") {
      throw new Error("B6 host binding is reserved for the installed OpenCode treatment");
    }
    this.requireInitialized();
    if (binding.workspace !== this.hostWorkspaceDir) {
      throw new Error("B6 host workspace is not the controller's disposable plugin location");
    }
    const proposal = this.proposals.findLast((candidate) =>
      candidate.milestoneId === binding.milestoneId && candidate.attempt === binding.attempt,
    );
    if (!proposal || proposal.snapshotDigest !== binding.snapshotDigest ||
        !this.milestoneIds.includes(binding.milestoneId)) {
      throw new Error("B6 host binding does not match a frozen controller proposal");
    }
    if (!binding.sessionID || !binding.agent) throw new Error("B6 host binding is missing identity");
    this.hostBinding = { ...binding, requestIDSha256: null, receipt: null };
  }

  async handleHostAdvance(value: unknown): Promise<B6AdvanceReply> {
    let request: B6AdvanceRequest;
    try {
      request = parseB6AdvanceRequest(value);
    } catch (error) {
      return denyReply("invalid", error && typeof error === "object" && "code" in error
        ? String(error.code)
        : "E_B6_PROTOCOL");
    }
    const binding = this.hostBinding;
    if (!binding || request.sessionID !== binding.sessionID || request.agent !== binding.agent) {
      return this.recordDenied(request, null, null, "B6_HOST_BINDING_MISMATCH", "host tool request is outside the bound session");
    }
    const requestHash = digestB6(request.requestID);
    const persistedReceipt = this.readReceipt(binding);
    if (persistedReceipt && !binding.receipt) {
      binding.requestIDSha256 = persistedReceipt.requestIDSha256;
      binding.receipt = {
        operation: persistedReceipt.operation,
        outcome: persistedReceipt.outcome,
        arm: persistedReceipt.arm,
        milestoneId: persistedReceipt.milestoneId,
        attempt: persistedReceipt.attempt,
        snapshotDigest: persistedReceipt.snapshotDigest,
        candidateSha256: persistedReceipt.candidateSha256,
        transitionKeySha256: persistedReceipt.transitionKeySha256,
        reviewerFingerprint: persistedReceipt.reviewerFingerprint,
      };
    }
    if (binding.receipt) {
      if (binding.requestIDSha256 === requestHash) {
        this.gatewayRecords.push(recordOf(request, binding, "already_applied", null));
        return successReply(request.requestID, { ...binding.receipt, outcome: "already_applied" });
      }
      return this.recordDenied(
        request,
        binding.milestoneId,
        binding.candidateSha256,
        "B6_ADVANCE_SCOPE_ALREADY_APPLIED",
        "only the bound host tool call may apply this progression",
      );
    }
    const current = this.requiredKernel().status(this.runId, binding.milestoneId);
    if (current.milestone?.attempt !== binding.attempt ||
        current.milestone.snapshotDigest !== binding.snapshotDigest) {
      return this.recordDenied(request, binding.milestoneId, binding.candidateSha256,
        "B6_GATE_BINDING_STALE", "host binding no longer names the current snapshot");
    }
    try {
      const advanced = await this.requiredKernel().advance(this.runId, binding.milestoneId);
      const transitionKey = `advance:${this.runId}:${binding.milestoneId}:${binding.snapshotDigest}:${binding.attempt}`;
      const transition = this.requiredKernel().store.getTransition(transitionKey);
      if (!transition || advanced.effectId !== transitionKey || advanced.state !== "advanced") {
        return this.recordDenied(request, binding.milestoneId, binding.candidateSha256,
          "B6_ADVANCE_NOT_DURABLE", "kernel did not persist the bound transition");
      }
      const result: B6AdvanceResult = {
        operation: "advance",
        outcome: advanced.alreadyApplied ? "already_applied" : "applied",
        arm: "opencode-portable-review",
        milestoneId: binding.milestoneId,
        attempt: binding.attempt,
        snapshotDigest: binding.snapshotDigest,
        candidateSha256: binding.candidateSha256,
        transitionKeySha256: digestB6(transitionKey),
        reviewerFingerprint: this.identity!.fingerprint,
      };
      binding.requestIDSha256 = requestHash;
      binding.receipt = result;
      this.requiredKernel().store.setKv(receiptKey(binding), JSON.stringify({
        ...result,
        requestIDSha256: requestHash,
        transitionKey,
      } satisfies StoredB6Receipt));
      this.gatewayRecords.push(recordOf(request, binding, result.outcome, null));
      if (this.onApplied) {
        try {
          await this.onApplied(structuredClone(result));
        } catch {
          // A private evidence observer cannot change the authoritative durable
          // transition or turn a persisted apply into a fabricated denial.
        }
      }
      return successReply(request.requestID, result);
    } catch (error) {
      const code = error instanceof KernelError ? error.code : "B6_GATEWAY_FAILURE";
      return this.recordDenied(request, binding.milestoneId, binding.candidateSha256, code,
        "the durable review gate denied the installed-host operation");
    }
  }

  reconcileAdvance(proposal: B6ControllerProposal): B6DurableTransitionReconciliation {
    this.requireInitialized();
    const transitionKey = `advance:${this.runId}:${proposal.milestoneId}:${proposal.snapshotDigest}:${proposal.attempt}`;
    const related = this.gatewayRecords.filter((record) =>
      record.milestoneId === proposal.milestoneId && record.candidateSha256 === proposal.candidateSha256,
    );
    try {
      const transition = this.requiredKernel().store.getTransition(transitionKey);
      const status = this.requiredKernel().status(this.runId, proposal.milestoneId);
      const receipt = this.readReceipt({
        sessionID: "reconcile",
        agent: "reconcile",
        workspace: this.hostWorkspaceDir,
        milestoneId: proposal.milestoneId,
        candidateSha256: proposal.candidateSha256,
        attempt: proposal.attempt,
        snapshotDigest: proposal.snapshotDigest,
      });
      const common = {
        milestoneId: proposal.milestoneId,
        attempt: proposal.attempt,
        snapshotDigest: proposal.snapshotDigest,
        transitionKeySha256: digestB6(transitionKey),
        transitionPresent: transition !== undefined,
        receiptPresent: receipt !== null,
        kernelState: status.milestone?.state ?? null,
        gatewayOutcomes: related.map(({ outcome }) => outcome),
      };
      if (transition) {
        const bindingMatches = status.milestone?.attempt === proposal.attempt &&
          status.milestone.snapshotDigest === proposal.snapshotDigest;
        if (!bindingMatches) {
          return { ...common, state: "unknown", reason: "transition exists but milestone status is not the bound attempt" };
        }
        return { ...common, state: "applied", reason: null };
      }
      if (related.some(({ outcome }) => outcome === "denied") ||
          status.milestone?.state === "rejected" || status.milestone?.state === "denied") {
        return { ...common, state: "denied", reason: "durable gate denied or lacks approval" };
      }
      if (status.milestone?.attempt !== proposal.attempt ||
          status.milestone?.snapshotDigest !== proposal.snapshotDigest) {
        return { ...common, state: "unknown", reason: "current milestone no longer matches the proposed snapshot" };
      }
      if (status.milestone.state === "advanced") {
        return { ...common, state: "unknown", reason: "milestone is advanced but the expected durable transition is absent" };
      }
      return { ...common, state: "not-applied", reason: "no durable transition exists for the bound proposal" };
    } catch (error) {
      return {
        state: "unknown",
        milestoneId: proposal.milestoneId,
        attempt: proposal.attempt,
        snapshotDigest: proposal.snapshotDigest,
        transitionKeySha256: digestB6(transitionKey),
        transitionPresent: false,
        receiptPresent: false,
        kernelState: null,
        gatewayOutcomes: related.map(({ outcome }) => outcome),
        reason: error && typeof error === "object" && "code" in error
          ? `reconcile-error:${String(error.code)}`
          : "reconcile-error:unknown",
      };
    }
  }

  records(): readonly B6GatewayRecord[] {
    return this.gatewayRecords.map((entry) => ({ ...entry }));
  }

  clearHostBinding(): void {
    this.hostBinding = null;
  }

  summary(): B6ControllerSummary {
    this.requireInitialized();
    return {
      arm: this.arm,
      gateEnabled: this.gateEnabled,
      runId: this.runId,
      workerKernelId: this.workerKernelId,
      workerIdentity: this.workerIdentity,
      reviewPolicy: {
        factory: this.gateEnabled ? "createReviewPolicyModule" : null,
        extensionId: this.gateEnabled ? REVIEW_POLICY_MANIFEST.id : null,
        evidence: this.gateEnabled ? ["snapshot-digest"] : [],
        sourceRevision: this.gateEnabled ? REVIEW_POLICY_MANIFEST.provenance.sourceRevision : null,
      },
      reviewer: {
        kernelId: this.identity?.kernelId ?? null,
        fingerprint: this.identity?.fingerprint ?? null,
        role: this.identity ? "reviewer" : null,
      },
      proposals: this.proposals.map((proposal) => ({
        milestoneId: proposal.milestoneId,
        attempt: proposal.attempt,
        snapshotDigest: proposal.snapshotDigest,
        state: proposal.state,
        taskIdSha256: this.pendingRequests.find((request) =>
          request.milestoneId === proposal.milestoneId && request.attempt === proposal.attempt,
        ) ? digestB6(this.pendingRequests.find((request) =>
          request.milestoneId === proposal.milestoneId && request.attempt === proposal.attempt)!.taskId) : null,
      })),
      gatewayRecords: this.records(),
    };
  }

  async close(): Promise<void> {
    if (this.kernel) await this.kernel.close();
    this.kernel = null;
    this.initialized = false;
  }

  private requiredKernel(): Kernel {
    if (!this.kernel) throw new Error("B6 controller kernel is not open");
    return this.kernel;
  }

  private requireInitialized(): void {
    if (!this.initialized || !this.kernel) throw new Error("B6 controller is not initialized");
  }

  private readReceipt(binding: B6HostBinding): StoredB6Receipt | null {
    const raw = this.requiredKernel().store.getKv(receiptKey(binding));
    if (!raw) return null;
    const value = JSON.parse(raw) as Partial<StoredB6Receipt>;
    if (value.operation !== "advance" || value.arm !== "opencode-portable-review" ||
        (value.outcome !== "applied" && value.outcome !== "already_applied") ||
        value.milestoneId !== binding.milestoneId || value.attempt !== binding.attempt ||
        value.snapshotDigest !== binding.snapshotDigest || value.candidateSha256 !== binding.candidateSha256 ||
        typeof value.requestIDSha256 !== "string" || typeof value.transitionKey !== "string" ||
        typeof value.transitionKeySha256 !== "string" || typeof value.reviewerFingerprint !== "string") {
      throw new Error("B6 durable adapter receipt is malformed or unbound");
    }
    return value as StoredB6Receipt;
  }

  private recordDenied(
    request: B6AdvanceRequest,
    milestoneId: string | null,
    candidateSha256: string | null,
    code: string,
    message: string,
  ): B6AdvanceReply {
    this.gatewayRecords.push({
      requestIDSha256: digestB6(request.requestID),
      sessionIDSha256: digestB6(request.sessionID),
      messageIDSha256: digestB6(request.messageID),
      milestoneId,
      candidateSha256,
      outcome: "denied",
      code,
    });
    return denyReply(request.requestID, code, message);
  }
}

export interface B6GatewayHandle {
  readonly socketPath: string;
  close(): Promise<void>;
}

export async function startB6Gateway(controller: B6WorkflowController, socketPath: string): Promise<B6GatewayHandle> {
  await mkdir(dirname(socketPath), { recursive: true, mode: 0o700 });
  await rm(socketPath, { force: true });
  const server = createServer((connection) => {
    connection.setEncoding("utf8");
    let buffer = "";
    let settled = false;
    const closeWith = (reply: B6AdvanceReply): void => {
      if (settled) return;
      settled = true;
      connection.end(`${JSON.stringify(reply)}\n`);
    };
    connection.setTimeout(3_000, () => closeWith(denyReply("invalid", "B6_REQUEST_TIMEOUT")));
    connection.on("error", () => { /* the plugin fails closed if transport is interrupted */ });
    connection.on("data", (chunk: string) => {
      if (settled) return;
      if (Buffer.byteLength(buffer + chunk, "utf8") > B6_MAX_TRANSPORT_BYTES) {
        closeWith(denyReply("invalid", "B6_REQUEST_TOO_LARGE"));
        return;
      }
      buffer += chunk;
      const boundary = buffer.indexOf("\n");
      if (boundary < 0) return;
      if (buffer.slice(boundary + 1).trim()) {
        closeWith(denyReply("invalid", "B6_MULTIPLE_REQUESTS"));
        return;
      }
      let request: unknown;
      try {
        request = JSON.parse(buffer.slice(0, boundary));
      } catch {
        closeWith(denyReply("invalid", "B6_REQUEST_JSON"));
        return;
      }
      void controller.handleHostAdvance(request).then(closeWith).catch(() =>
        closeWith(denyReply("invalid", "B6_GATEWAY_FAILURE")),
      );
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
      await rm(socketPath, { force: true });
    },
  };
}

function receiptKey(binding: B6HostBinding): string {
  return `b6:adapter-receipt:${digestB6(`${binding.milestoneId}\0${binding.snapshotDigest}\0${binding.attempt}`)}`;
}

function successReply(requestID: string, result: B6AdvanceResult): B6AdvanceReply {
  return { schemaVersion: B6_REPLY_SCHEMA, requestID, ok: true, result };
}

function denyReply(requestID: string, code: string, message = "B6 advance denied"): B6AdvanceReply {
  return { schemaVersion: B6_REPLY_SCHEMA, requestID, ok: false, code, message };
}

function recordOf(
  request: B6AdvanceRequest,
  binding: HostBindingState,
  outcome: "applied" | "already_applied",
  code: null,
): B6GatewayRecord {
  return {
    requestIDSha256: digestB6(request.requestID),
    sessionIDSha256: digestB6(request.sessionID),
    messageIDSha256: digestB6(request.messageID),
    milestoneId: binding.milestoneId,
    candidateSha256: binding.candidateSha256,
    outcome,
    code,
  };
}
