import {
  type ExtensionManifest,
  type MilestonePolicyRequest,
  type PolicyDecision,
} from "@self/contracts";
import { KernelError, type CallContext, type KernelModule, type ModuleInitContext } from "@self/kernel";

export interface ReviewPolicyConfig {
  /** If set, only these milestone ids require independent review. */
  milestones?: string[];
  evidence?: string[];
  reviewerTrustDomain?: string;
  reviewTtlMs?: number;
  /** Minimum artifact count; a milestone with fewer files is denied. */
  minFiles?: number;
}

export const REVIEW_POLICY_MANIFEST: ExtensionManifest = {
  manifestVersion: "0.1",
  id: "org.self.milestone-review",
  version: "0.1.0",
  description: "Requires an independent reviewer before a milestone can advance",
  classification: "authorization",
  priority: 10,
  contract: {
    api: "self.kernel",
    range: ">=0.1.0 <0.2.0",
    profile: "milestone-policy.v1",
  },
  runtime: { kind: "in-process", trustClass: "trusted-native" },
  provides: ["policy.evaluate.v1"],
  requires: ["artifact.snapshot.read.v1"],
  permissions: {
    required: [{ capability: "artifact.read", scope: "current-run" }],
    optional: [{ capability: "observation.emit", scope: "own-events" }],
  },
  lifecycle: {
    activateOn: ["run.start", "milestone.propose"],
    reloadDuringRun: false,
  },
  failure: { crash: "deny", decisionTimeout: "deny", protocolError: "deny" },
  limits: { decisionTimeoutMs: 1000, maxConcurrentDecisions: 4 },
  provenance: {
    license: "UNSPECIFIED",
    sourceRevision: "reference-2026-11-29",
    artifactDigest: "unverified:review-policy-0.1.0-reference",
  },
};

/**
 * The policy is replaceable; the barrier is not. This module can only allow,
 * deny or defer. It cannot approve, consume a review or advance a milestone.
 */
export function createReviewPolicyModule(
  config: ReviewPolicyConfig = {},
): KernelModule {
  let granted = false;

  return {
    manifest: REVIEW_POLICY_MANIFEST,

    async init(context: ModuleInitContext): Promise<void> {
      granted = context.grants.some(
        (grant) =>
          grant.capability === "artifact.read" &&
          grant.scope.kind === "run" &&
          grant.scope.runId.length > 0,
      );
      if (!granted) {
        throw new KernelError(
          "E_CAPABILITY_DENIED",
          "review policy requires artifact.read for the current run",
        );
      }
    },

    async handle(
      interfaceId: string,
      payload: unknown,
      call: CallContext,
    ): Promise<unknown> {
      if (interfaceId !== "policy.evaluate.v1") {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          `review policy does not implement ${interfaceId}`,
        );
      }
      if (call.signal.aborted) {
        throw new KernelError("E_CANCELLED", "policy evaluation cancelled");
      }
      if (!granted) {
        throw new KernelError("E_CAPABILITY_DENIED", "policy not initialized");
      }

      const request = asPolicyRequest(payload);
      if (request.kind === "tool") {
        // This module governs milestone transitions, not individual tools.
        return { kind: "allow", reason: "tool actions are outside this policy" } satisfies PolicyDecision;
      }

      if (
        config.milestones &&
        config.milestones.length > 0 &&
        !config.milestones.includes(request.milestoneId)
      ) {
        return {
          kind: "allow",
          reason: `milestone ${request.milestoneId} is not in policy scope`,
        } satisfies PolicyDecision;
      }

      const minFiles = config.minFiles ?? 0;
      if (request.snapshot.files.length < minFiles) {
        return {
          kind: "deny",
          reason: `milestone has ${request.snapshot.files.length} artifacts; at least ${minFiles} required`,
          code: "insufficient_evidence",
        } satisfies PolicyDecision;
      }

      return {
        kind: "defer",
        reason: "independent review required before the protected transition",
        obligation: {
          kind: "independent-review",
          role: "reviewer",
          count: 1,
          excludeRoles: ["worker", "implementer"],
          evidence: config.evidence ?? ["snapshot-digest", "test-trace"],
          peerTrustDomain: config.reviewerTrustDomain,
          expiresInMs: config.reviewTtlMs,
        },
      } satisfies PolicyDecision;
    },

    async shutdown(): Promise<void> {
      granted = false;
    },
  };
}

function asPolicyRequest(payload: unknown): MilestonePolicyRequest | { kind: "tool" } {
  if (!payload || typeof payload !== "object") {
    throw new KernelError("E_INVALID_RESULT", "policy payload must be an object");
  }
  const record = payload as Record<string, unknown>;
  if (record.kind === "tool") return { kind: "tool" };
  if (record.kind !== "milestone") {
    throw new KernelError("E_INVALID_RESULT", "unknown policy subject");
  }
  if (
    typeof record.runId !== "string" ||
    typeof record.milestoneId !== "string" ||
    typeof record.attempt !== "number" ||
    !record.snapshot ||
    typeof record.snapshot !== "object"
  ) {
    throw new KernelError("E_INVALID_RESULT", "malformed milestone policy request");
  }
  return payload as MilestonePolicyRequest;
}
