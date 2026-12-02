import type {
  CapabilityGrant,
  CapabilityRequest,
  ExtensionManifest,
  ObservationEvent,
  PeerCandidate,
  PeerConnectionInfo,
  PolicyDecision,
  ReviewResultPayload,
  ReviewTaskAck,
  ReviewTaskRequest,
  SignedReviewResult,
  SnapshotRef,
} from "@self/contracts";
import type { Clock } from "./clock.js";
import type { PeerRecord, Store } from "./store.js";

/**
 * The in-process extension ABI is specified by `@self/contracts`.
 * It is re-exported here so kernel-side hosts and modules keep one import
 * surface; the definitions are not duplicated.
 */
export type {
  CallContext,
  KernelModule,
  ModuleInitContext,
  ModuleServices,
} from "@self/contracts";

export interface CreateSnapshotInput {
  runId: string;
  milestoneId: string;
  sourceDir: string;
  exclude?: string[];
  now?: Date;
}

export interface ArtifactPort {
  createSnapshot(input: CreateSnapshotInput): Promise<SnapshotRef>;
  getSnapshot(digest: string): SnapshotRef | undefined;
  readFile(digest: string, path: string): Promise<Uint8Array>;
}

export interface VerifiedReview {
  payload: ReviewResultPayload;
  reviewer: PeerRecord;
}

export interface ReviewPort {
  requestReview(
    request: ReviewTaskRequest,
    options?: { allowedReviewerIds?: readonly string[] },
  ): Promise<ReviewTaskAck>;
  /** Verify the signature and return the paired reviewer. Binding/state checks belong to the kernel. */
  verifyResult(signed: SignedReviewResult): Promise<VerifiedReview>;
}

export interface ObservationSink {
  emit(event: ObservationEvent): void;
}

export type CapabilityPolicy = (
  request: CapabilityRequest,
  manifest: ExtensionManifest,
) => boolean;

export interface HostOptions {
  kernelId: string;
  store: Store;
  artifacts: ArtifactPort;
  review: ReviewPort;
  clock?: Clock;
  observations?: ObservationSink;
  capabilityPolicy?: CapabilityPolicy;
  defaultDecisionTimeoutMs?: number;
  workspaceRoot?: string;
  currentRunId?: string;
  reviewerIds?: string[];
  trustDomain?: string;
  peerId?: string;
  peers?: {
    discover(): Promise<import("@self/contracts").PeerCandidate[]>;
    connect(peerId: string): Promise<import("@self/contracts").PeerConnectionInfo>;
  };
}

export interface ProcessRegistration {
  manifest: ExtensionManifest;
  command: string[];
  cwd?: string;
  env?: Record<string, string>;
}

export interface InvokeOptions {
  runId?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  idempotencyKey?: string;
  traceId?: string;
}

export interface RegistrationResult {
  extensionId: string;
  grants: CapabilityGrant[];
  missingRequired: CapabilityRequest[];
  denied: CapabilityRequest[];
}

export type PolicyEvaluation =
  | { ok: true; decision: PolicyDecision }
  | { ok: false; reason: string; code: "E_TIMEOUT" | "E_PROTOCOL" | "E_INVALID_RESULT" };

export interface PolicyProvider {
  extensionId: string;
  priority: number;
  manifest: ExtensionManifest;
}
