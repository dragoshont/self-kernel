/**
 * Minimal policy.evaluate.v1 fixtures for the Phase 2 core experiments.
 *
 * These are standalone in-process authorization modules built only from the
 * public `@self/contracts` types and the frozen contract constants. They are NOT
 * imported from `@self/conformance` or any helper, so the dependency surface under
 * test stays minimal. Each module requests zero capabilities, which resolves to a
 * non-empty grant set trivially and therefore activates under the reference
 * kernel's default capability policy.
 */

import type {
  CallContext,
  ExtensionManifest,
  KernelModule,
  ModuleInitContext,
  PolicyDecision,
} from "@self/contracts";
import { KernelError } from "@self/contracts";

export interface PolicySubject {
  kind: string;
  runId?: string;
  action?: { actionId: string; kind: string; payload: Record<string, unknown> };
  milestoneId?: string;
  worker?: { kernelId: string; identity: string; roles: string[] };
  snapshot?: unknown;
}

export type DecideFn = (
  subject: PolicySubject,
  call: CallContext,
) => PolicyDecision;

const BASE_MANIFEST: ExtensionManifest = {
  manifestVersion: "0.1",
  id: "local.phase2.core.policy",
  version: "0.1.0",
  description: "Phase 2 core deterministic policy fixture",
  classification: "authorization",
  priority: 10,
  contract: {
    api: "self.kernel",
    range: ">=0.1.0 <0.2.0",
    profile: "milestone-policy.v1",
  },
  runtime: { kind: "in-process", trustClass: "trusted-native" },
  provides: ["policy.evaluate.v1"],
  requires: [],
  permissions: { required: [], optional: [] },
  lifecycle: { activateOn: ["run.start", "milestone.propose"], reloadDuringRun: false },
  failure: { crash: "deny", decisionTimeout: "deny", protocolError: "deny" },
  limits: { decisionTimeoutMs: 1000, maxConcurrentDecisions: 4 },
  provenance: {
    license: "Apache-2.0",
    sourceRevision: "phase2-core-2026-12-03",
    artifactDigest: "fixture:phase2-core-policy-0.1.0",
  },
};

export interface MakePolicyOptions {
  id: string;
  decide: DecideFn;
  /** Simulate a mandatory provider that cannot come up (activation throws). */
  initThrows?: string;
  crash?: "deny" | "optional";
  calls?: Array<{ subject: PolicySubject }>;
}

export function makePolicyModule(options: MakePolicyOptions): KernelModule {
  const manifest: ExtensionManifest = {
    ...structuredClone(BASE_MANIFEST),
    id: options.id,
    description: `Phase 2 core policy fixture ${options.id}`,
    failure: { ...BASE_MANIFEST.failure, crash: options.crash ?? "deny" },
    provenance: {
      license: "Apache-2.0",
      sourceRevision: "phase2-core-2026-12-03",
      artifactDigest: `fixture:${options.id}`,
    },
  };
  const allowed = new Set<string>(["policy.evaluate.v1"]);

  return {
    manifest,
    async init(_ctx: ModuleInitContext): Promise<void> {
      if (options.initThrows) {
        throw new KernelError("E_PROTOCOL", options.initThrows);
      }
    },
    async handle(
      interfaceId: string,
      payload: unknown,
      call: CallContext,
    ): Promise<unknown> {
      if (!allowed.has(interfaceId)) {
        throw new KernelError("E_UNSUPPORTED_SEMANTICS", `unhandled ${interfaceId}`);
      }
      if (call.signal.aborted) {
        throw new KernelError("E_CANCELLED", "policy evaluation cancelled");
      }
      const subject = payload as PolicySubject;
      options.calls?.push({ subject });
      return options.decide(subject, call);
    },
    async shutdown(): Promise<void> {},
  };
}

// ----- decision helpers -----

export const allowAll: DecideFn = () => ({ kind: "allow", reason: "core fixture allow" });

export const denyAll: DecideFn = (subject) => ({
  kind: "deny",
  reason: `core fixture deny for ${subject.kind}`,
  code: "core_fixture_deny",
});

/** Tool path: returning `defer` is rejected by the reference (contract 0.1). */
export const deferOnTool: DecideFn = (subject) => {
  if (subject.kind === "tool") {
    return reviewObligation("tool defer attempt");
  }
  return { kind: "allow", reason: "milestone allowed by defer-on-tool fixture" };
};

/** Milestone path: a valid independent-review obligation. Tools always allow. */
export const deferOnMilestone: DecideFn = (subject) => {
  if (subject.kind === "milestone") {
    return reviewObligation("milestone defer");
  }
  return { kind: "allow", reason: "tool allowed by defer-on-milestone fixture" };
};

/** Deny a milestone that carries fewer than `minFiles` snapshot entries. */
export function milestoneAllowUnlessFewFiles(minFiles: number): DecideFn {
  return (subject) => {
    if (subject.kind === "milestone") {
      const snapshot = subject.snapshot as { files?: unknown[] } | undefined;
      const files = snapshot?.files?.length ?? 0;
      if (files < minFiles) {
        return {
          kind: "deny",
          reason: `snapshot has ${files} files, need ${minFiles}`,
          code: "insufficient_evidence",
        };
      }
    }
    return { kind: "allow", reason: "milestone snapshot sufficient" };
  };
}

/** Allow only a principal whose worker identity equals `allowedIdentity`. */
export function principalGated(allowedIdentity: string): DecideFn {
  return (subject) => {
    const identity = subject.worker?.identity;
    if (identity === allowedIdentity) {
      return { kind: "allow", reason: `principal ${allowedIdentity} admitted` };
    }
    return {
      kind: "deny",
      reason: `principal ${String(identity)} not admitted (want ${allowedIdentity})`,
      code: "principal_mismatch",
    };
  };
}

export const toolAllowMilestoneDeny: DecideFn = (subject) =>
  subject.kind === "tool"
    ? { kind: "allow", reason: "tool allow" }
    : { kind: "deny", reason: "milestone deny", code: "core_fixture_deny" };

function reviewObligation(reason: string): PolicyDecision {
  return {
    kind: "defer",
    reason,
    obligation: {
      kind: "independent-review",
      role: "reviewer",
      count: 1,
      excludeRoles: ["worker", "implementer"],
      evidence: ["snapshot-digest", "test-trace"],
    },
  };
}
