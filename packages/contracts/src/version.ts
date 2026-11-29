/**
 * Version constants for the experimental self.kernel contract.
 *
 * Everything in this package is EXPERIMENTAL. Interfaces are versioned in the
 * identifier itself (`.v1`) and the kernel API range is deliberately narrow:
 * a change that needs new behaviour gets a new identifier, not a silent edit.
 */

export const KERNEL_API = "self.kernel" as const;
export const KERNEL_API_VERSION = "0.1.0" as const;
export const KERNEL_API_RANGE = ">=0.1.0 <0.2.0" as const;
export const MANIFEST_VERSION = "0.1" as const;
export const EXTENSION_RPC_PROTOCOL = "self.extension-rpc.v1" as const;
export const PEER_REVIEW_PROTOCOL = "self.peer-review.v1" as const;
export const MILESTONE_POLICY_PROFILE = "milestone-policy.v1" as const;
