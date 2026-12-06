import { z } from "zod";

export const SERVICE_PROTOCOL = "self.kernel.service/1";
export const SERVICE_NAME = "self-kernel-server";
export const SERVICE_VERSION = "0.1.0";
export const EXPECTED_KERNEL_API_VERSION = "0.1.0";
export const SUPPORTED_PROFILES = ["C1", "C2"] as const;
export const MAX_BODY_BYTES = 512 * 1024;
export const MAX_BUNDLE_BYTES = 128 * 1024;
export const MAX_FILES = 64;
export const WORKER_ID = "opencode-worker";
export const WORKER_PRINCIPAL = "spiffe://self.local/kernel/opencode-worker";
export const MILESTONE_ID = "release";
const runId = z.string().uuid();
const identifier = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u);
export const PublicReviewerPinSchema = z.strictObject({
  kernelId: identifier,
  spiffeId: z.string().max(512),
  roles: z.array(identifier).min(1).max(32),
  publicKeyPem: z.string().min(1).max(16 * 1024),
});
export type PublicReviewerPin = z.infer<typeof PublicReviewerPinSchema>;
export const ToolInputs = {
  self_kernel_handshake: z.strictObject({ serviceProtocol: z.string().min(1).max(64), nonce: z.string().min(8).max(128), requiredProfiles: z.array(z.string().min(1).max(32)).max(8).default([]) }),
  self_kernel_start_run: z.strictObject({}),
  self_kernel_prepare: z.strictObject({ runId, files: z.array(z.strictObject({ path: z.string().min(1).max(512), content: z.string().max(MAX_BUNDLE_BYTES) })).max(MAX_FILES) }),
  self_kernel_submit_review: z.strictObject({ runId, review: z.record(z.string(), z.unknown()) }),
  self_kernel_commit: z.strictObject({ runId, snapshotDigest: z.string().regex(/^[a-f0-9]{64}$/u), attempt: z.number().int().positive() }),
  self_kernel_cancel: z.strictObject({ runId, reason: z.string().min(1).max(256).default("operator cancelled") }),
  self_kernel_status: z.strictObject({ runId }),
} as const;
export type ToolName = keyof typeof ToolInputs;
export const TOOL_NAMES = Object.keys(ToolInputs) as ToolName[];
export const TOOL_DESCRIPTIONS: Record<ToolName, string> = {
  self_kernel_handshake: "Validate the local service protocol, profiles and nonce; this is not remote attestation.",
  self_kernel_start_run: "Create a server-owned review-gated run with a fixed trusted worker identity.",
  self_kernel_prepare: "Freeze inline artifact bytes and require independent signed review before release.",
  self_kernel_submit_review: "Submit an externally signed review; this tool cannot mint reviewer authority.",
  self_kernel_commit: "Advance only the exact current reviewed snapshot/attempt; effect is durable kernel state.",
  self_kernel_cancel: "Cancel a run before any future protected transition.",
  self_kernel_status: "Read the current run, milestone, obligations and approvals; no shell/file execution.",
};
export class ServiceError extends Error {
  constructor(readonly code: string, message: string) { super(message); this.name = "ServiceError"; }
}
export interface Handshake {
  serviceProtocol: typeof SERVICE_PROTOCOL;
  serverId: string;
  instanceId: string;
  nonce: string;
  kernelApiVersion: string;
  profiles: string[];
  tools: ToolName[];
  reviewerConfigured: boolean;
  effectBoundary: "milestone.advance";
  trustClass: "trusted-native";
}
export interface ConnectionFile {
  serviceProtocol: typeof SERVICE_PROTOCOL;
  serverId: string;
  endpoint: string;
  workerTokenFile: string;
}
