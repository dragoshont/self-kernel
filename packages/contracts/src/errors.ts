import type { RpcErrorCode } from "./messages.js";

/**
 * The single structured error type used across the kernel and its extensions.
 *
 * It lives in `@self/contracts`, not in `@self/kernel`, so that an extension can
 * fail a call with a typed code without importing the kernel implementation at
 * runtime. `@self/kernel` re-exports these symbols unchanged, so one class
 * identity is shared by every in-process participant: an error thrown by an
 * extension is the same class the kernel catches.
 */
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
