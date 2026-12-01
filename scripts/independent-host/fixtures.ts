import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { canonicalJson, sha256Hex, type ReviewResultPayload, type ReviewTaskRequest, type SignedReviewResult } from "@self/contracts";
import { PinnedEs256Verifier, type PublicReviewerPin } from "./verifier.js";

/** Test/demo only: the private key stays in memory and is never exported. */
export function ephemeralReviewer(kernelId = "fixture-reviewer", roles = ["reviewer"]) {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pin: PublicReviewerPin = {
    kernelId, roles,
    spiffeId: `spiffe://independent.test/kernel/${kernelId}`,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
  const verifier = new PinnedEs256Verifier();
  const identity = verifier.pair(pin);
  return {
    pin, identity, verifier,
    sign(payload: ReviewResultPayload): SignedReviewResult {
      const header = Buffer.from(canonicalJson({ alg: "ES256", kid: identity.keyId })).toString("base64url");
      const encoded = Buffer.from(canonicalJson(payload)).toString("base64url");
      const input = `${header}.${encoded}`;
      const signature = sign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" });
      return { payload: structuredClone(payload), signature: { alg: "ES256", kid: identity.keyId, jws: `${input}.${signature.toString("base64url")}` } };
    },
    payload(task: ReviewTaskRequest, overrides: Partial<ReviewResultPayload> = {}): ReviewResultPayload {
      const now = Date.now();
      return {
        reviewId: randomUUID(), taskId: task.taskId, runId: task.runId, milestoneId: task.milestoneId,
        snapshotDigest: task.snapshotDigest, attempt: task.attempt,
        reviewer: { kernelId, spiffeId: pin.spiffeId, role: "reviewer" },
        verdict: "approve", findings: [],
        evidence: task.evidence.map((label) => ({ label, digest: label === "snapshot-digest" ? task.snapshotDigest : sha256Hex(`scripted-fixture:${label}`) })),
        issuedAt: new Date(now).toISOString(),
        expiresAt: new Date(Math.min(now + 60_000, Date.parse(task.deadlineAt))).toISOString(),
        ...overrides,
      };
    },
  };
}

export const FIXTURE_WORKER = {
  kernelId: "independent-worker",
  identity: "spiffe://independent.test/kernel/independent-worker",
  roles: ["worker", "implementer"],
};

export const FIXTURE_POLICY = {
  milestones: ["release"], minFiles: 1,
  evidence: ["snapshot-digest", "test-trace"],
  reviewerTrustDomain: "independent.test", reviewTtlMs: 300_000,
};
