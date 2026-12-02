import type { CapabilityGrant } from "./capabilities.js";
import type { ExtensionManifest } from "./manifest.js";
import type {
  PeerCandidate,
  PeerConnectionInfo,
  ReviewTaskAck,
  ReviewTaskRequest,
  ToolActionOutcome,
  ToolActionRequest,
} from "./interfaces.js";

/**
 * In-process extension ABI.
 *
 * These are the only members an extension implements and the only members the
 * host promises to provide. They live in `@self/contracts` so an extension can
 * be compiled and executed against the contracts package alone; `@self/kernel`
 * re-exports them for hosts that already depend on the kernel.
 */

export interface CallContext {
  extensionId: string;
  requestId: string;
  traceId: string;
  deadlineMs: number;
  idempotencyKey?: string;
  signal: AbortSignal;
  runId?: string;
}

/**
 * Host facilities handed to a module at init. A conforming host mediates these
 * methods and enforces grants; this object does not itself grant filesystem or
 * store access. Native in-process code still has ambient process authority.
 */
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
