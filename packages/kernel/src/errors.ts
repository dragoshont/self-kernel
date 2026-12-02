import type { ExtensionManifest, RpcErrorCode } from "@self/contracts";

/**
 * The error types are defined in `@self/contracts` so extensions can throw them
 * without loading the kernel. They are re-exported here for hosts and modules
 * that already import `@self/kernel`; the class identity is identical.
 */
export {
  KernelError,
  TimeoutError,
  CancelledError,
  isKernelError,
} from "@self/contracts";

export function policyFailureAction(failure: ExtensionManifest["failure"], code: RpcErrorCode) {
  if (code === "E_TIMEOUT") return failure.decisionTimeout;
  if (code === "E_INVALID_RESULT") return failure.protocolError ?? failure.crash;
  return failure.crash;
}
