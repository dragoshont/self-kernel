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
  ToolActionOutcome,
  ToolActionRequest,
} from "@self/contracts";
import type { Clock } from "./clock.js";
import type { PeerRecord, Store } from "./store.js";

export interface CallContext {
  extensionId: string;
  requestId: string;
  traceId: string;
  deadlineMs: number;
  idempotencyKey?: string;
  signal: AbortSignal;
  runId?: string;
}

export interface ModuleServices {
  nowIso(): string;
  emit(type: string, data: Record<string, unknown>): void;
  readSnapshot(digest: string, path: string): Promise<Uint8Array>;
  requestReview(request: ReviewTaskRequest): Promise<ReviewTaskAck>;
  discoverPeers(): Promise<PeerCandidate[]>;
  connectPeer(peerId: string): Promise<PeerConnectionInfo>;
}

export interface ModuleInitContext {
  kernelId: string;
  extensionId: string;
  grants: CapabilityGrant[];
  config: Record<string, unknown>;
  services: ModuleServices;
}

/**
 * A module is the implementation behind an extension manifest. In-process
 * modules are trusted native code: the host controls dispatch and capabilities,
 * but the module still has the OS authority of the kernel process.
 */
export interface KernelModule {
  readonly manifest: ExtensionManifest;
  init(context: ModuleInitContext): Promise<void>;
  handle(
    interfaceId: string,
    payload: unknown,
    context: CallContext,
  ): Promise<unknown>;
  /** Best-effort post-effect observation. It may never alter or replay an effect. */
  afterTool?(
    action: ToolActionRequest,
    outcome: ToolActionOutcome,
  ): void | Promise<void>;
  shutdown(): Promise<void>;
}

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
