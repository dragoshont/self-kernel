import type { ExtensionManifest, RpcErrorCode } from "@self/contracts";

export class KernelError extends Error {
  readonly code: RpcErrorCode;
  readonly details?: unknown;
  readonly retryable: boolean;

  constructor(
    code: RpcErrorCode,
    message: string,
    options: { details?: unknown; retryable?: boolean; cause?: unknown } = {},
  ) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "KernelError";
    this.code = code;
    this.details = options.details;
    this.retryable = options.retryable ?? false;
  }
}

export class TimeoutError extends KernelError {
  constructor(message: string, details?: unknown) {
    super("E_TIMEOUT", message, { details, retryable: true });
    this.name = "TimeoutError";
  }
}

export class CancelledError extends KernelError {
  constructor(message: string, details?: unknown) {
    super("E_CANCELLED", message, { details, retryable: false });
    this.name = "CancelledError";
  }
}

export function isKernelError(value: unknown): value is KernelError {
  return value instanceof KernelError;
}

export function policyFailureAction(failure: ExtensionManifest["failure"], code: RpcErrorCode) {
  if (code === "E_TIMEOUT") return failure.decisionTimeout;
  if (code === "E_INVALID_RESULT") return failure.protocolError ?? failure.crash;
  return failure.crash;
}
