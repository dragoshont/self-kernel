import type { CapabilityName } from "./capabilities.js";

/**
 * The six extension points from §6 of the research, plus the review-result
 * direction needed to bind a verdict to an immutable snapshot.
 *
 * `direction` is from the kernel's point of view:
 *  - "extension" means the extension implements it and the kernel calls it.
 *  - "host" means the kernel implements it and the extension calls it.
 */
export const INTERFACE_REGISTRY = {
  "policy.evaluate.v1": {
    direction: "extension",
    purpose: "Return allow, deny or a deferred durable obligation",
  },
  "artifact.snapshot.read.v1": {
    direction: "host",
    purpose: "Bounded read access to one immutable snapshot",
  },
  "review.request.v1": {
    direction: "host",
    purpose: "Create a durable review task on an independent reviewer",
  },
  "review.result.v1": {
    direction: "extension",
    purpose: "Produce a structured, snapshot-bound review result",
  },
  "tool.execute.v1": {
    direction: "extension",
    purpose: "Execute an authorized action and report its outcome",
  },
  "peer.service.v1": {
    direction: "host",
    purpose: "Discover candidates and connect to authenticated peers",
  },
  "observation.emit.v1": {
    direction: "host",
    purpose: "Emit an event for logging and metrics (never a veto)",
  },
} as const;

export type InterfaceId = keyof typeof INTERFACE_REGISTRY;

export const INTERFACE_IDS = Object.keys(INTERFACE_REGISTRY) as InterfaceId[];

export function isInterfaceId(value: string): value is InterfaceId {
  return Object.prototype.hasOwnProperty.call(INTERFACE_REGISTRY, value);
}

export interface ArtifactFileRef {
  path: string;
  sha256: string;
  size: number;
  mode?: number;
}

export interface SnapshotRef {
  digest: string;
  runId: string;
  milestoneId: string;
  files: ArtifactFileRef[];
  createdAt: string;
}

export interface MilestonePolicyRequest {
  kind: "milestone";
  runId: string;
  milestoneId: string;
  attempt: number;
  snapshot: SnapshotRef;
  worker: { kernelId: string; identity: string; roles: string[] };
  context: Record<string, unknown>;
}

/** Tool authorization uses the same policy interface with a different subject. */
export interface ToolPolicyRequest {
  kind: "tool";
  runId: string;
  action: ToolActionRequest;
  worker: { kernelId: string; identity: string; roles: string[] };
  context: Record<string, unknown>;
}

export type PolicyEvaluationInput = MilestonePolicyRequest | ToolPolicyRequest;

/** @deprecated Use MilestonePolicyRequest; kept for 0.1 call sites. */
export type PolicyEvaluationRequest = MilestonePolicyRequest;

export interface ReviewObligationRequest {
  kind: "independent-review";
  role: "reviewer";
  /** 0.1 supports one result per obligation; larger thresholds are rejected. */
  count: number;
  /** Roles that may not satisfy this obligation (must include "worker"). */
  excludeRoles: string[];
  /** Evidence labels the reviewer must address. */
  evidence: string[];
  peerTrustDomain?: string;
  expiresInMs?: number;
}

export type PolicyDecision =
  | { kind: "allow"; reason?: string }
  | { kind: "deny"; reason: string; code?: string }
  | { kind: "defer"; obligation: ReviewObligationRequest; reason?: string };

export interface ReviewTaskRequest {
  taskId: string;
  runId: string;
  milestoneId: string;
  snapshotDigest: string;
  attempt: number;
  evidence: string[];
  requestedBy: { kernelId: string; spiffeId: string };
  deadlineAt: string;
  peerTrustDomain?: string;
  /** Base URL for authenticated artifact retrieval, e.g. https://127.0.0.1:1234 */
  artifactEndpoint?: string;
}

export interface ReviewTaskAck {
  taskId: string;
  accepted: boolean;
  reason?: string;
  reviewer: { kernelId: string; spiffeId: string; role: string };
}

export interface ReviewFinding {
  code: string;
  severity: "info" | "warning" | "blocking";
  message: string;
}

export interface ReviewEvidenceRef {
  label: string;
  digest: string;
}

export interface ReviewResultPayload {
  reviewId: string;
  taskId: string;
  runId: string;
  milestoneId: string;
  snapshotDigest: string;
  attempt: number;
  reviewer: { kernelId: string; spiffeId: string; role: string };
  verdict: "approve" | "reject";
  findings: ReviewFinding[];
  evidence: ReviewEvidenceRef[];
  issuedAt: string;
  expiresAt: string;
}

export interface SignedReviewResult {
  payload: ReviewResultPayload;
  signature: { alg: "ES256"; kid: string; jws: string };
}

export function isReviewResultPayload(value: unknown): value is ReviewResultPayload {
  if (!isRecord(value)) return false;
  const reviewer = isRecord(value.reviewer) ? value.reviewer : undefined;
  if (
    !nonEmptyString(value.reviewId) ||
    !nonEmptyString(value.taskId) ||
    !nonEmptyString(value.runId) ||
    !nonEmptyString(value.milestoneId) ||
    !digestString(value.snapshotDigest) ||
    !Number.isInteger(value.attempt) ||
    (value.attempt as number) < 1 ||
    !reviewer ||
    !nonEmptyString(reviewer.kernelId) ||
    !nonEmptyString(reviewer.spiffeId) ||
    !/^spiffe:\/\/[^/]+\/kernel\/.+/.test(reviewer.spiffeId as string) ||
    reviewer.role !== "reviewer" ||
    (value.verdict !== "approve" && value.verdict !== "reject") ||
    !isDenseReviewArray(value.findings, isReviewFinding) ||
    !isDenseReviewArray(value.evidence, isReviewEvidenceRef) ||
    !isoDate(value.issuedAt) ||
    !isoDate(value.expiresAt) ||
    Date.parse(value.expiresAt as string) <= Date.parse(value.issuedAt as string)
  ) {
    return false;
  }
  return true;
}

export function isSignedReviewResult(value: unknown): value is SignedReviewResult {
  if (!isRecord(value) || !isRecord(value.signature)) return false;
  if (!isReviewResultPayload(value.payload)) return false;
  const parts = nonEmptyString(value.signature.jws)
    ? (value.signature.jws as string).split(".")
    : [];
  return (
    value.signature.alg === "ES256" &&
    digestString(value.signature.kid) &&
    parts.length === 3 &&
    parts.every((part) => part.length > 0)
  );
}

function isReviewFinding(value: unknown): boolean {
  return (
    isRecord(value) &&
    nonEmptyString(value.code) &&
    (value.severity === "info" || value.severity === "warning" || value.severity === "blocking") &&
    nonEmptyString(value.message)
  );
}

function isReviewEvidenceRef(value: unknown): boolean {
  return isRecord(value) && nonEmptyString(value.label) && digestString(value.digest);
}

function isDenseReviewArray(value: unknown, validate: (entry: unknown) => boolean): boolean {
  if (!Array.isArray(value)) return false;
  // Array#every skips holes, but the persisted JSON representation does not.
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.hasOwn(value, index) || !validate(value[index])) return false;
  }
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function digestString(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function isoDate(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

export interface ToolActionRequest {
  actionId: string;
  kind: "shell" | "write" | "read";
  payload: Record<string, unknown>;
}

export interface ToolActionOutcome {
  actionId: string;
  status: "succeeded" | "failed" | "denied" | "cancelled";
  exitCode?: number;
  detail?: string;
  /** True when the kernel returned a previously recorded effect. */
  alreadyApplied?: boolean;
}

export interface ObservationEvent {
  type: string;
  at: string;
  extensionId: string;
  runId?: string;
  data: Record<string, unknown>;
}

export interface PeerCandidate {
  peerId: string;
  endpoint: string;
  spiffeId: string;
  source: "hint" | "mdns" | "manual";
  /** Discovery is never trust. */
  trusted: false;
}

export interface PeerConnectionInfo {
  peerId: string;
  spiffeId: string;
  endpoint: string;
  roles: string[];
  trustDomain: string;
}

/** Map interface ids to the capability a caller must hold. */
export const INTERFACE_CAPABILITY: Partial<Record<InterfaceId, CapabilityName>> = {
  "artifact.snapshot.read.v1": "artifact.read",
  "review.request.v1": "review.request",
  "review.result.v1": "review.respond",
  "tool.execute.v1": "tool.execute",
  "peer.service.v1": "peer.connect",
  "observation.emit.v1": "observation.emit",
};
