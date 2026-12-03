/**
 * Stub review port + structurally valid signed-review builder for the durable
 * gate fixtures. The reference kernel never verifies the JWS itself: it defers to
 * ReviewPort.verifyResult and owns binding/state checks. These stubs exist only to
 * drive the deterministic gate paths; they authenticate nothing.
 */

import type {
  ReviewTaskAck,
  ReviewTaskRequest,
  ReviewResultPayload,
  SignedReviewResult,
} from "@self/contracts";
import type { PeerRecord, ReviewPort, VerifiedReview } from "@self/kernel";
import { sha256 } from "../lib/harness.js";

const HEX = (label: string): string => sha256(label);

export interface StubReviewer {
  kernelId: string;
  spiffeId: string;
  trustDomain: string;
}

export const STUB_REVIEWER: StubReviewer = {
  kernelId: "reviewer-1",
  spiffeId: "spiffe://self.local/kernel/reviewer-1",
  trustDomain: "self.local",
};

/** Review port that optionally accepts dispatch and returns a synthetic peer. */
export function makeStubReviewPort(accepted = true): ReviewPort {
  return {
    async requestReview(request: ReviewTaskRequest): Promise<ReviewTaskAck> {
      if (!accepted) {
        return {
          taskId: request.taskId,
          accepted: false,
          reason: "stub declined",
          reviewer: { ...STUB_REVIEWER, role: "reviewer" },
        };
      }
      return {
        taskId: request.taskId,
        accepted: true,
        reviewer: {
          kernelId: STUB_REVIEWER.kernelId,
          spiffeId: STUB_REVIEWER.spiffeId,
          role: "reviewer",
        },
      };
    },
    async verifyResult(signed: SignedReviewResult): Promise<VerifiedReview> {
      const reviewer: PeerRecord = {
        peerId: signed.payload.reviewer.kernelId,
        spiffeId: signed.payload.reviewer.spiffeId,
        fingerprint: signed.signature.kid,
        roles: ["reviewer"],
        trustDomain: STUB_REVIEWER.trustDomain,
        pairedAt: signed.payload.issuedAt,
      };
      return { payload: signed.payload, reviewer };
    },
  };
}

export interface BuildReviewInput {
  reviewId: string;
  taskId: string;
  runId: string;
  milestoneId: string;
  snapshotDigest: string;
  attempt: number;
  evidenceLabels: string[];
  verdict?: "approve" | "reject";
  issuedAtMs?: number;
  ttlMs?: number;
}

/**
 * Construct a structurally valid SignedReviewResult bound to a specific
 * task/attempt/snapshot. The signature is syntactically correct (ES256, 3-part
 * JWS, 64-hex kid) but cryptographically meaningless; the reference kernel relies
 * on ReviewPort.verifyResult, which these stubs provide.
 */
export function buildSignedReview(input: BuildReviewInput): SignedReviewResult {
  const issuedAtMs = input.issuedAtMs ?? Date.now();
  const issuedAt = new Date(issuedAtMs).toISOString();
  const expiresAt = new Date(issuedAtMs + (input.ttlMs ?? 300_000)).toISOString();
  const payload: ReviewResultPayload = {
    reviewId: input.reviewId,
    taskId: input.taskId,
    runId: input.runId,
    milestoneId: input.milestoneId,
    snapshotDigest: input.snapshotDigest,
    attempt: input.attempt,
    reviewer: {
      kernelId: STUB_REVIEWER.kernelId,
      spiffeId: STUB_REVIEWER.spiffeId,
      role: "reviewer",
    },
    verdict: input.verdict ?? "approve",
    findings: [],
    evidence: input.evidenceLabels.map((label) => ({
      label,
      digest: label === "snapshot-digest" ? input.snapshotDigest : HEX(label),
    })),
    issuedAt,
    expiresAt,
  };
  return {
    payload,
    signature: {
      alg: "ES256",
      kid: HEX("reviewer-1-fingerprint"),
      // syntactically valid 3-part JWS; not verified by the kernel
      jws: `${HEX("sig-h").slice(0, 40)}.${HEX("sig-p").slice(0, 40)}.${HEX("sig-s").slice(0, 40)}`,
    },
  };
}
