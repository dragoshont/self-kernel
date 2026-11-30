import { EXTENSION_RPC_PROTOCOL, KERNEL_API, KERNEL_API_VERSION } from "./version.js";

/** Typed failure codes. Codes are part of the experimental contract. */
export const RPC_ERROR_CODES = [
  "E_PROTOCOL",
  "E_UNSUPPORTED_SEMANTICS",
  "E_UNSUPPORTED_CONTRACT",
  "E_UNSUPPORTED_TRUST_CLASS",
  "E_CAPABILITY_DENIED",
  "E_TIMEOUT",
  "E_CANCELLED",
  "E_INVALID_RESULT",
  "E_STALE_APPROVAL",
  "E_DUPLICATE",
  "E_BUDGET_EXCEEDED",
  "E_NOT_ACTIVE",
  "E_DENIED",
  "E_UNAUTHORIZED_PEER",
  "E_INSECURE_TRANSPORT",
] as const;

export type RpcErrorCode = (typeof RPC_ERROR_CODES)[number];

export interface RpcCallParams {
  protocol: typeof EXTENSION_RPC_PROTOCOL;
  contract: { api: typeof KERNEL_API; version: string };
  extensionId: string;
  requestId: string;
  /** Absolute epoch milliseconds. The callee must stop before this instant. */
  deadlineMs: number;
  /** Required for effects that must not be duplicated across retries. */
  idempotencyKey?: string;
  traceId: string;
  payload: unknown;
}

export interface RpcRequest {
  jsonrpc: "2.0";
  id: string;
  method: string;
  params: RpcCallParams;
}

export interface RpcResultEnvelope {
  jsonrpc: "2.0";
  id: string;
  result: { ok: true; value: unknown };
}

export interface RpcErrorEnvelope {
  jsonrpc: "2.0";
  id: string;
  error: {
    code: RpcErrorCode;
    message: string;
    data?: unknown;
    retryable?: boolean;
  };
}

export type RpcResponse = RpcResultEnvelope | RpcErrorEnvelope;

export interface RpcCancelNotification {
  jsonrpc: "2.0";
  method: "$/cancelRequest";
  params: { requestId: string; reason?: string };
}

export interface RpcInitializeParams {
  protocol: typeof EXTENSION_RPC_PROTOCOL;
  contract: { api: typeof KERNEL_API; version: string };
  extensionId: string;
  kernel: { kernelId: string };
  grants: Array<{
    capability: string;
    scope: unknown;
    grantedAt: string;
    expiresAt?: string;
  }>;
  config?: Record<string, unknown>;
}

export interface RpcInitializeResult {
  extensionId: string;
  manifestId: string;
  manifestVersion: string;
  ready: boolean;
  /** Interfaces the extension actually registered. Must match the manifest. */
  provides: string[];
}

export function isRpcRequest(value: unknown): value is RpcRequest {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<RpcRequest>;
  return (
    candidate.jsonrpc === "2.0" &&
    typeof candidate.id === "string" &&
    typeof candidate.method === "string" &&
    !!candidate.params &&
    candidate.params.protocol === EXTENSION_RPC_PROTOCOL
  );
}

export function isRpcResponse(value: unknown): value is RpcResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const candidate = value as Partial<RpcResultEnvelope & RpcErrorEnvelope>;
  if (candidate.jsonrpc !== "2.0" || typeof candidate.id !== "string" || "method" in candidate) {
    return false;
  }
  if ("result" in candidate) {
    const result = candidate.result;
    return !("error" in candidate) && !!result && typeof result === "object" &&
      result.ok === true && Object.hasOwn(result, "value");
  }
  const error = candidate.error;
  return !!error && typeof error === "object" && RPC_ERROR_CODES.includes(error.code) &&
    typeof error.message === "string" &&
    (error.retryable === undefined || typeof error.retryable === "boolean");
}

export function makeRequest(
  id: string,
  method: string,
  params: Omit<RpcCallParams, "protocol" | "contract">,
): RpcRequest {
  return {
    jsonrpc: "2.0",
    id,
    method,
    params: {
      ...params,
      protocol: EXTENSION_RPC_PROTOCOL,
      contract: { api: KERNEL_API, version: KERNEL_API_VERSION },
    },
  };
}
