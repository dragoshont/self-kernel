import {
  grantCovers,
  isCapabilityName,
  isDeclarativeScope,
  type CapabilityCheck,
  type CapabilityGrant,
  type CapabilityRequest,
  type ExtensionManifest,
  type GrantScope,
  type ProtectedResource,
} from "@self/contracts";
import type { CapabilityPolicy } from "./types.js";

export interface BrokerContext {
  kernelId: string;
  currentRunId?: string;
  workspaceRoot?: string;
  reviewerIds?: string[];
  trustDomain?: string;
  peerId?: string;
  assignedTaskId?: string;
  snapshotDigest?: string;
  nowIso: string;
}

export interface ResolvedGrants {
  grants: CapabilityGrant[];
  missingRequired: CapabilityRequest[];
  denied: CapabilityRequest[];
}

/**
 * Computes concrete grants from declarative manifest requests. The manifest is
 * an input to this decision, never the decision itself.
 */
export class CapabilityBroker {
  constructor(
    private readonly context: BrokerContext,
    private readonly policy: CapabilityPolicy = () => false,
  ) {}

  setCurrentRun(runId: string | undefined, nowIso = new Date().toISOString()): void {
    this.context.currentRunId = runId;
    this.context.nowIso = nowIso;
  }

  resolve(manifest: ExtensionManifest): ResolvedGrants {
    const grants: CapabilityGrant[] = [];
    const missingRequired: CapabilityRequest[] = [];
    const denied: CapabilityRequest[] = [];
    const seen = new Set<string>();

    const handle = (request: CapabilityRequest, optional: boolean): void => {
      const key = `${request.capability}\u0000${request.scope}`;
      if (seen.has(key)) return;
      seen.add(key);

      if (
        !isCapabilityName(request.capability) ||
        !isDeclarativeScope(request.capability, request.scope)
      ) {
        // Manifest validation should have caught this. Fail closed.
        if (optional) denied.push(request);
        else missingRequired.push(request);
        return;
      }

      if (!this.policy(request, manifest)) {
        if (optional) denied.push(request);
        else missingRequired.push(request);
        return;
      }

      const scope = this.resolveScope(request, manifest.id);
      if (!scope) {
        if (optional) denied.push(request);
        else missingRequired.push(request);
        return;
      }

      grants.push({
        capability: request.capability,
        scope,
        grantedAt: this.context.nowIso,
        grantedBy: "kernel-policy",
      });
    };

    for (const request of manifest.permissions.required) handle(request, false);
    for (const request of manifest.permissions.optional) handle(request, true);

    return { grants, missingRequired, denied };
  }

  check(
    grants: CapabilityGrant[],
    capability: string,
    resource: ProtectedResource,
    nowIso = this.context.nowIso,
  ): CapabilityCheck {
    const now = Date.parse(nowIso);
    for (const grant of grants) {
      if (grant.capability !== capability) continue;
      if (grant.expiresAt && Date.parse(grant.expiresAt) <= now) continue;
      if (grantCovers(grant.scope, resource)) return { ok: true, grant };
    }
    return {
      ok: false,
      reason: `no grant for ${capability} covering ${resource.kind}`,
    };
  }

  private resolveScope(
    request: CapabilityRequest,
    extensionId: string,
  ): GrantScope | undefined {
    const { scope } = request;
    switch (scope) {
      case "current-run":
        return this.context.currentRunId
          ? { kind: "run", runId: this.context.currentRunId }
          : undefined;
      case "snapshot":
        return this.context.snapshotDigest
          ? { kind: "snapshot", digest: this.context.snapshotDigest }
          : undefined;
      case "paired-reviewers":
        return this.context.reviewerIds && this.context.reviewerIds.length > 0
          ? {
              kind: "reviewers",
              reviewerIds: [...this.context.reviewerIds],
              trustDomain: this.context.trustDomain,
            }
          : undefined;
      case "assigned-task":
        return this.context.assignedTaskId
          ? { kind: "assigned-task", taskId: this.context.assignedTaskId }
          : undefined;
      case "workspace":
        return this.context.workspaceRoot
          ? { kind: "workspace", root: this.context.workspaceRoot }
          : undefined;
      case "trust-domain":
        return this.context.trustDomain
          ? { kind: "trust-domain", trustDomain: this.context.trustDomain }
          : undefined;
      case "paired-peer":
        return this.context.peerId
          ? { kind: "paired-peer", peerId: this.context.peerId }
          : undefined;
      case "own-events":
        return { kind: "own-events", extensionId };
      case "own-namespace":
        return { kind: "own-namespace", extensionId };
      case "self":
        return { kind: "self", kernelId: this.context.kernelId };
      case "kernel":
        return { kind: "kernel", kernelId: this.context.kernelId };
    }
  }
}
