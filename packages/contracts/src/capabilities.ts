/**
 * Capability names, declarative scopes and resolved grants.
 *
 * A manifest REQUESTS a capability with a declarative scope such as
 * `current-run`. The host RESOLVES that request into a concrete grant (for
 * example `{kind:"run", runId:"run-1"}`) using its own policy. A manifest can
 * never grant itself authority: unknown names or scopes fail activation.
 */

export const CAPABILITY_REGISTRY = {
  "artifact.read": {
    description: "Read an immutable artifact snapshot",
    scopes: ["current-run", "snapshot"],
  },
  "artifact.write": {
    description: "Create a snapshot for the current run",
    scopes: ["current-run"],
  },
  "review.request": {
    description: "Ask a peer service to perform an independent review",
    scopes: ["paired-reviewers"],
  },
  "review.respond": {
    description: "Return a verdict for an assigned review task",
    scopes: ["assigned-task"],
  },
  "review.verify": {
    description: "Verify a signed review result",
    scopes: ["paired-reviewers"],
  },
  "tool.execute": {
    description: "Execute a tool action inside the granted workspace",
    scopes: ["workspace"],
  },
  "peer.discover": {
    description: "Obtain discovery hints (never trust) for candidate peers",
    scopes: ["trust-domain"],
  },
  "peer.connect": {
    description: "Open an authenticated connection to a paired peer",
    scopes: ["paired-peer"],
  },
  "observation.emit": {
    description: "Emit observation events; these never authorize anything",
    scopes: ["own-events"],
  },
  "state.write": {
    description: "Write durable state inside the extension's own namespace",
    scopes: ["own-namespace"],
  },
  "identity.read": {
    description: "Read the host kernel identity",
    scopes: ["self"],
  },
  "clock.read": {
    description: "Read the host clock",
    scopes: ["kernel"],
  },
} as const;

export type CapabilityName = keyof typeof CAPABILITY_REGISTRY;
export type DeclarativeScope =
  (typeof CAPABILITY_REGISTRY)[CapabilityName]["scopes"][number];

export const CAPABILITY_NAMES = Object.keys(CAPABILITY_REGISTRY) as CapabilityName[];

export interface CapabilityRequest {
  capability: CapabilityName;
  scope: DeclarativeScope;
  /** @deprecated Array membership in `permissions.required` or `permissions.optional` is authoritative. */
  optional?: boolean;
}

/** A resolved authority. Resources are matched against these values. */
export type GrantScope =
  | { kind: "run"; runId: string }
  | { kind: "snapshot"; digest: string }
  | { kind: "reviewers"; reviewerIds: string[]; trustDomain?: string }
  | { kind: "assigned-task"; taskId: string }
  | { kind: "workspace"; root: string }
  | { kind: "trust-domain"; trustDomain: string }
  | { kind: "paired-peer"; peerId: string }
  | { kind: "own-events"; extensionId: string }
  | { kind: "own-namespace"; extensionId: string }
  | { kind: "self"; kernelId: string }
  | { kind: "kernel"; kernelId: string };

export interface CapabilityGrant {
  capability: CapabilityName;
  scope: GrantScope;
  grantedAt: string;
  expiresAt?: string;
  /** Human-readable note recorded by the host, never supplied by the extension. */
  grantedBy?: string;
}

export function isCapabilityName(value: string): value is CapabilityName {
  return Object.prototype.hasOwnProperty.call(CAPABILITY_REGISTRY, value);
}

export function isDeclarativeScope(
  capability: CapabilityName,
  scope: string,
): scope is DeclarativeScope {
  return (CAPABILITY_REGISTRY[capability].scopes as readonly string[]).includes(scope);
}

/** A resource the host is about to touch on behalf of an extension. */
export type ProtectedResource =
  | { kind: "run"; runId: string }
  | { kind: "snapshot"; digest: string; runId: string }
  | { kind: "reviewers"; reviewerIds: string[] }
  | { kind: "assigned-task"; taskId: string; reviewerId: string }
  | { kind: "workspace"; root: string }
  | { kind: "trust-domain"; trustDomain: string }
  | { kind: "paired-peer"; peerId: string }
  | { kind: "own-events"; extensionId: string }
  | { kind: "own-namespace"; extensionId: string }
  | { kind: "self"; kernelId: string }
  | { kind: "kernel"; kernelId: string };

export type CapabilityCheck =
  | { ok: true; grant: CapabilityGrant }
  | { ok: false; reason: string };

/**
 * Match a resolved grant against a concrete resource. Matching is structural
 * and deliberately conservative: the sole cross-kind case is a current-run
 * grant covering a snapshot that carries that exact run ID. No wildcards or
 * implicit parent-directory/peer/trust-domain hierarchy.
 */
export function grantCovers(grant: GrantScope, resource: ProtectedResource): boolean {
  // A current-run grant is a bounded access path to snapshots belonging to
  // that run. It is not a bare/wildcard snapshot grant: the resource must carry
  // the same runId. All other scope kinds require exact structural matches.
  if (grant.kind === "run" && resource.kind === "snapshot") {
    return grant.runId === resource.runId;
  }
  if (grant.kind !== resource.kind) return false;
  switch (grant.kind) {
    case "run":
      return grant.runId === (resource as { runId: string }).runId;
    case "snapshot": {
      const r = resource as { digest: string };
      return grant.digest === r.digest;
    }
    case "reviewers": {
      const r = resource as { reviewerIds: string[] };
      return r.reviewerIds.every((id) => grant.reviewerIds.includes(id));
    }
    case "assigned-task": {
      const r = resource as { taskId: string };
      return grant.taskId === r.taskId;
    }
    case "workspace": {
      const r = resource as { root: string };
      return normalizePath(grant.root) === normalizePath(r.root);
    }
    case "trust-domain":
      return grant.trustDomain === (resource as { trustDomain: string }).trustDomain;
    case "paired-peer":
      return grant.peerId === (resource as { peerId: string }).peerId;
    case "own-events":
      return grant.extensionId === (resource as { extensionId: string }).extensionId;
    case "own-namespace":
      return grant.extensionId === (resource as { extensionId: string }).extensionId;
    case "self":
      return grant.kernelId === (resource as { kernelId: string }).kernelId;
    case "kernel":
      return grant.kernelId === (resource as { kernelId: string }).kernelId;
  }
}

function normalizePath(path: string): string {
  return path.replace(/\/+$/, "") || "/";
}
