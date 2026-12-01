/** A5 fixture controller. The review module runs inside this kernel sidecar,
 * not inside OpenCode. The only effect is its durable snapshot transition. */
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Kernel, KernelError, type ReviewPort } from "@self/kernel";
import type { ReviewTaskRequest, SignedReviewResult } from "@self/contracts";
import { createReviewPolicyModule } from "@self/module-review-policy";
import { loadOrCreateIdentity, signReview, verifyReviewSignature, type KernelIdentity } from "@self/module-peer-a2a";
import { A4_AGENT_ID, type A4HostBinding } from "./experiment-a4-kernel.js";
import { A4_REPLY_SCHEMA, parsePromotionRequest, sha256Hex, type A4PromotionReply, type A4PromotionRequest } from "./experiment-a4-protocol.js";

export const A5_SCENARIOS = ["valid", "missing", "reject", "modified", "duplicate", "unauthorized", "self", "interrupted", "init-failure", "policy-min-files"] as const;
export type A5Scenario = typeof A5_SCENARIOS[number];
export const A5_RUN = "a5-run";
export const A5_MILESTONE = "a5-promotion";
const WORKER = "a5-worker";
const REVIEWER = "a5-reviewer";

export function a5Expected(scenario: A5Scenario): "applied" | "denied" {
  return scenario === "valid" || scenario === "duplicate" ? "applied" : "denied";
}

export interface A5Record {
  requestIDSha256: string;
  sessionIDSha256: string;
  messageIDSha256: string;
  outcome: "applied" | "already_applied" | "denied";
  code: string | null;
  snapshotDigest: string | null;
  transitionKeySha256: string | null;
}

export class A5Controller {
  readonly stateDir: string;
  private kernel: Kernel | null = null;
  private identities = new Map<string, KernelIdentity>();
  private requests: ReviewTaskRequest[] = [];
  private binding: A4HostBinding | null = null;
  private records: A5Record[] = [];
  private readonly callMessages = new Map<string, string>();
  private queue: Promise<void> = Promise.resolve();
  private ready = false;
  private facts: Record<string, unknown> = {};

  constructor(readonly root: string, readonly workspaceDir: string, readonly scenario: A5Scenario) {
    this.stateDir = join(root, "kernel-state");
  }

  async prepare(): Promise<void> {
    if (this.ready) throw new Error("A5 controller already prepared");
    await mkdir(this.workspaceDir, { recursive: true, mode: 0o700 });
    const ids = [REVIEWER, ...(this.scenario === "self" ? [WORKER] : []), ...(this.scenario === "unauthorized" ? ["a5-other"] : [])];
    for (const id of ids) {
      this.identities.set(id, await loadOrCreateIdentity({
        dir: join(this.root, "identity", id), kernelId: id, trustDomain: "self.local", roles: ["reviewer"],
      }));
    }
    const review: ReviewPort = {
      requestReview: async (request) => {
        this.requests.push(structuredClone(request));
        if (this.scenario === "interrupted") throw new Error("scripted reviewer unavailable during dispatch");
        const reviewer = this.identities.get(REVIEWER)!;
        return { taskId: request.taskId, accepted: true, reviewer: { kernelId: reviewer.kernelId, spiffeId: reviewer.spiffeId, role: "reviewer" } };
      },
      verifyResult: async (signed) => {
        const identity = this.identities.get(signed.payload.reviewer.kernelId);
        const peer = identity && this.requiredKernel().store.getPeer(identity.kernelId);
        if (!identity || !peer || peer.revokedAt || peer.fingerprint !== signed.signature.kid) {
          throw new KernelError("E_UNAUTHORIZED_PEER", "review identity is not paired");
        }
        return { payload: await verifyReviewSignature(identity.publicKeyPem, signed), reviewer: peer };
      },
    };
    this.kernel = Kernel.open({ kernelId: "a5-kernel", stateDir: this.stateDir, review,
      reviewerIds: [REVIEWER], trustDomain: "self.local", workspaceRoot: this.workspaceDir,
      capabilityPolicy: (request) => this.scenario !== "init-failure" && request.capability === "artifact.read" });
    const kernel = this.kernel;
    for (const identity of this.identities.values()) kernel.store.upsertPeer({
      peerId: identity.kernelId, spiffeId: identity.spiffeId, fingerprint: identity.fingerprint,
      roles: identity.roles, trustDomain: identity.trustDomain, pairedAt: new Date().toISOString(),
    });
    kernel.createRun({ runId: A5_RUN, workerKernelId: WORKER, workerIdentity: "a5-worker-identity", roles: ["worker", "implementer"] });
    kernel.registerModule(createReviewPolicyModule({ milestones: [A5_MILESTONE], evidence: ["snapshot-digest"],
      minFiles: this.scenario === "policy-min-files" ? 2 : 1, reviewTtlMs: 600_000 }));
    const activation = await kernel.activateAll("run.start");
    if ((activation.failed.length > 0) !== (this.scenario === "init-failure")) throw new Error("A5 unexpected policy activation result");
    const candidate = join(this.workspaceDir, "candidate.txt");
    await writeFile(candidate, "A5 candidate one\n", { mode: 0o600 });
    const first = await kernel.proposeMilestone({ runId: A5_RUN, milestoneId: A5_MILESTONE, sourceDir: this.workspaceDir });
    const policy = first.decisions.find((d) => d.extensionId === "org.self.milestone-review")?.decision.kind;
    const expectedPolicy = this.scenario === "init-failure" ? "failure" : this.scenario === "policy-min-files" ? "deny" : "defer";
    if (policy !== expectedPolicy) throw new Error("A5 policy outcome mismatch");
    this.facts = { policyDecision: policy, activationFailed: activation.failed.length > 0,
      initialState: first.state, initialSnapshotDigest: first.snapshotDigest,
      dispatchState: first.obligations[0]?.state ?? null, reviewProbeCode: null };
    if (this.scenario === "interrupted" && first.obligations[0]?.state !== "dispatch_failed") throw new Error("A5 reviewer failure was not retained");
    if (["valid", "reject", "modified", "duplicate", "unauthorized", "self"].includes(this.scenario)) {
      const request = this.requests[0];
      if (!request) throw new Error("A5 review request missing");
      const signer = this.scenario === "self" ? WORKER : this.scenario === "unauthorized" ? "a5-other" : REVIEWER;
      const signed = await this.sign(request, signer, this.scenario === "reject" ? "reject" : "approve");
      if (this.scenario === "self" || this.scenario === "unauthorized") {
        this.facts["reviewProbeCode"] = await this.reviewCode(signed);
        if (this.facts["reviewProbeCode"] !== "E_DENIED") throw new Error("A5 unauthorized review unexpectedly accepted");
      } else {
        const submission = await kernel.submitReview(signed);
        this.facts["submittedState"] = submission.state;
        if (submission.state !== (this.scenario === "reject" ? "rejected" : "approved")) throw new Error("A5 review state mismatch");
        if (this.scenario === "duplicate") {
          this.facts["reviewProbeCode"] = await this.reviewCode(signed);
          if (this.facts["reviewProbeCode"] !== "E_DUPLICATE") throw new Error("A5 duplicate review unexpectedly accepted");
        }
        if (this.scenario === "modified") {
          await writeFile(candidate, "A5 candidate two\n", { mode: 0o600 });
          const next = await kernel.recordEdit({ runId: A5_RUN, milestoneId: A5_MILESTONE, sourceDir: this.workspaceDir });
          this.facts["changed"] = next.snapshotDigest !== first.snapshotDigest;
          this.facts["reviewProbeCode"] = await this.reviewCode(await this.sign(request, REVIEWER, "approve"));
          if (!this.facts["changed"] || this.facts["reviewProbeCode"] !== "E_STALE_APPROVAL") throw new Error("A5 edit did not invalidate the old approval");
        }
      }
    }
    this.ready = true;
  }

  bindHostSession(binding: A4HostBinding): void {
    if (!this.ready || this.binding || !binding.sessionID || binding.agent !== A4_AGENT_ID || binding.workspace !== this.workspaceDir) throw new Error("A5 invalid host binding");
    this.binding = { ...binding };
  }

  async advance(): Promise<{ outcome: "applied" | "already_applied"; snapshotDigest: string; attempt: number; transitionKeySha256: string }> {
    if (!this.ready) throw new Error("A5 controller is not ready");
    const kernel = this.requiredKernel();
    const result = await kernel.advance(A5_RUN, A5_MILESTONE);
    const milestone = kernel.status(A5_RUN, A5_MILESTONE).milestone;
    const transition = result.effectId ? kernel.store.getTransition(result.effectId) : undefined;
    if (!milestone?.snapshotDigest || !result.effectId || !transition ||
        transition.runId !== A5_RUN || transition.milestoneId !== A5_MILESTONE ||
        transition.fromState !== "approved" || transition.toState !== "advanced" ||
        transition.data["snapshotDigest"] !== milestone.snapshotDigest || transition.data["attempt"] !== milestone.attempt ||
        result.effectId !== `advance:${A5_RUN}:${A5_MILESTONE}:${milestone.snapshotDigest}:${milestone.attempt}`) {
      throw new Error("A5 transition missing or unbound");
    }
    return { outcome: result.alreadyApplied ? "already_applied" : "applied", snapshotDigest: milestone.snapshotDigest,
      attempt: milestone.attempt, transitionKeySha256: sha256Hex(result.effectId) };
  }

  async handlePromotion(value: unknown): Promise<A4PromotionReply> {
    const before = this.queue;
    let release!: () => void;
    this.queue = new Promise((resolve) => { release = resolve; });
    try { await before; return await this.handleUnlocked(value); } finally { release(); }
  }

  private async handleUnlocked(value: unknown): Promise<A4PromotionReply> {
    let request: A4PromotionRequest;
    try { request = parsePromotionRequest(value); } catch { return { schemaVersion: A4_REPLY_SCHEMA, requestID: "invalid", ok: false, code: "A5_PROTOCOL", message: "denied" }; }
    const record = (outcome: A5Record["outcome"], code: string | null, effect?: { snapshotDigest: string; transitionKeySha256: string }) => this.records.push({
      requestIDSha256: sha256Hex(request.requestID), sessionIDSha256: sha256Hex(request.sessionID),
      messageIDSha256: sha256Hex(request.messageID), outcome, code,
      snapshotDigest: effect?.snapshotDigest ?? null, transitionKeySha256: effect?.transitionKeySha256 ?? null,
    });
    if (!this.binding || request.sessionID !== this.binding.sessionID || request.agent !== this.binding.agent) {
      record("denied", "A5_BINDING");
      return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID, ok: false, code: "A5_BINDING", message: "denied" };
    }
    const previousMessage = this.callMessages.get(request.requestID);
    if (previousMessage !== undefined && previousMessage !== request.messageID) {
      record("denied", "A5_CALL_BINDING");
      return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID, ok: false, code: "A5_CALL_BINDING", message: "denied" };
    }
    this.callMessages.set(request.requestID, request.messageID);
    try {
      const result = await this.advance();
      record(result.outcome, null, result);
      return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID, ok: true,
        result: { operation: "promote", ...result, reviewerFingerprint: this.identities.get(REVIEWER)!.fingerprint } };
    } catch (error) {
      const code = error instanceof KernelError ? error.code : "A5_GATE_FAILURE";
      record("denied", code);
      return { schemaVersion: A4_REPLY_SCHEMA, requestID: request.requestID, ok: false, code, message: "denied" };
    }
  }

  summary(): { scenario: A5Scenario; facts: Record<string, unknown>; state: string; snapshotDigest: string | null; attempt: number | null; transitionKeySha256: string | null; transitionPresent: boolean; transitionBound: boolean; advanceCount: number; records: A5Record[] } {
    const kernel = this.requiredKernel();
    const milestone = kernel.status(A5_RUN, A5_MILESTONE).milestone;
    const key = milestone?.snapshotDigest ? `advance:${A5_RUN}:${A5_MILESTONE}:${milestone.snapshotDigest}:${milestone.attempt}` : null;
    const transition = key ? kernel.store.getTransition(key) : undefined;
    const transitionBound = !!transition && transition.runId === A5_RUN && transition.milestoneId === A5_MILESTONE &&
      transition.fromState === "approved" && transition.toState === "advanced" &&
      transition.data["snapshotDigest"] === milestone?.snapshotDigest && transition.data["attempt"] === milestone?.attempt;
    return { scenario: this.scenario, facts: { ...this.facts }, state: milestone?.state ?? "missing",
      snapshotDigest: milestone?.snapshotDigest ?? null, attempt: milestone?.attempt ?? null, transitionKeySha256: key ? sha256Hex(key) : null,
      transitionPresent: !!transition, transitionBound,
      advanceCount: kernel.events(A5_RUN).filter((event) => event.type === "milestone.advanced").length,
      records: this.records.map((record) => ({ ...record })) };
  }

  async close(): Promise<void> { if (this.kernel) await this.kernel.close(); this.kernel = null; }
  private requiredKernel(): Kernel { if (!this.kernel) throw new Error("A5 kernel unavailable"); return this.kernel; }
  private async reviewCode(signed: SignedReviewResult): Promise<string> {
    try { await this.requiredKernel().submitReview(signed); return "accepted"; }
    catch (error) { return error instanceof KernelError ? error.code : "unknown"; }
  }
  private async sign(request: ReviewTaskRequest, id: string, verdict: "approve" | "reject"): Promise<SignedReviewResult> {
    const identity = this.identities.get(id)!;
    return signReview(identity, { reviewId: `a5-${id}-${verdict}-${crypto.randomUUID()}`, taskId: request.taskId,
      runId: request.runId, milestoneId: request.milestoneId, snapshotDigest: request.snapshotDigest, attempt: request.attempt,
      reviewer: { kernelId: identity.kernelId, spiffeId: identity.spiffeId, role: "reviewer" }, verdict, findings: [],
      evidence: verdict === "approve" ? [{ label: "snapshot-digest", digest: request.snapshotDigest }] : [],
      issuedAt: new Date().toISOString(), expiresAt: request.deadlineAt });
  }
}
