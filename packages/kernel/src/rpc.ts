import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import {
  EXTENSION_RPC_PROTOCOL,
  KERNEL_API,
  KERNEL_API_VERSION,
  isRpcResponse,
  makeRequest,
  type RpcCancelNotification,
  type RpcErrorCode,
  type RpcInitializeParams,
  type RpcInitializeResult,
  type RpcRequest,
  type RpcResponse,
} from "@self/contracts";
import { newId } from "./clock.js";
import { CancelledError, KernelError, TimeoutError } from "./errors.js";
import type { CallContext, KernelModule, ModuleServices } from "./types.js";

/** Conservative transport limits used when nothing stricter is supplied. */
export const DEFAULT_MAX_REQUEST_BYTES = 1024 * 1024;
export const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout;
  cleanup: () => void;
}

export interface ChildProcessTransportOptions {
  command: string[];
  cwd?: string;
  env?: Record<string, string>;
  extensionId: string;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  onCrash?: (error: Error) => void;
  onEvent?: (type: string, data: Record<string, unknown>) => void;
}

/**
 * Newline-delimited JSON-RPC over stdio. This is a local, reliable transport
 * (in the spirit of HashiCorp go-plugin), not a network protocol. A subprocess
 * is NOT a sandbox: it keeps the OS authority of the user that spawned it.
 */
export class ChildProcessTransport {
  private child: ChildProcessWithoutNullStreams | null = null;
  private buffer = "";
  private readonly pending = new Map<string, Pending>();
  private closed = false;
  private stopping = false;
  private crashReported = false;
  private initialized = false;
  private shutdownPromise?: Promise<void>;

  constructor(private readonly options: ChildProcessTransportOptions) {}

  get pid(): number | undefined {
    return this.child?.pid;
  }

  async start(init: Omit<RpcInitializeParams, "protocol" | "contract">): Promise<RpcInitializeResult> {
    if (this.child || this.closed || this.stopping) {
      throw new KernelError("E_PROTOCOL", "transport cannot start");
    }
    const child = spawn(this.options.command[0]!, this.options.command.slice(1), {
      cwd: this.options.cwd,
      env: { ...process.env, ...this.options.env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child = child;

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => this.onData(chunk));
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      if (chunk.trim().length > 0) {
        process.stderr.write(`[extension ${this.options.extensionId}] ${chunk}`);
      }
    });
    child.on("error", (error) => {
      this.failAll(error);
      this.reportCrash(error);
    });
    // `exit` can precede pending stdout. A reply on the wire must be
    // classified before the process exit settles an authorization request.
    child.on("close", (code, signal) => {
      const error = this.buffer.trim()
        ? new KernelError("E_INVALID_RESULT", "extension exited with an unterminated response")
        : new KernelError(
            "E_PROTOCOL",
            `extension process exited (code=${code ?? "null"}, signal=${signal ?? "null"})`,
          );
      this.failAll(error);
      this.reportCrash(error);
    });

    const params: RpcInitializeParams = {
      protocol: EXTENSION_RPC_PROTOCOL,
      contract: { api: KERNEL_API, version: KERNEL_API_VERSION },
      extensionId: this.options.extensionId,
      kernel: init.kernel,
      grants: init.grants,
      config: init.config,
    };
    const request: RpcRequest = {
      jsonrpc: "2.0",
      id: newId("init"),
      method: "$/initialize",
      params: {
        ...params,
        requestId: newId("req"),
        deadlineMs: Date.now() + 5000,
        traceId: newId("trace"),
        payload: null,
      },
    };
    const result = (await this.send(request, 5000)) as RpcInitializeResult;
    if (!result || result.ready !== true) {
      throw new KernelError("E_PROTOCOL", "extension did not become ready");
    }
    this.initialized = true;
    return result;
  }

  async request(
    method: string,
    payload: unknown,
    options: {
      timeoutMs: number;
      signal?: AbortSignal;
      idempotencyKey?: string;
      traceId?: string;
    },
  ): Promise<unknown> {
    if (this.closed || this.stopping) throw new KernelError("E_PROTOCOL", "transport closed");
    if (!this.initialized) throw new KernelError("E_PROTOCOL", "transport not initialized");
    const id = newId("rpc");
    const request = makeRequest(id, method, {
      extensionId: this.options.extensionId,
      requestId: id,
      deadlineMs: Date.now() + options.timeoutMs,
      idempotencyKey: options.idempotencyKey,
      traceId: options.traceId ?? newId("trace"),
      payload,
    });
    return this.send(request, options.timeoutMs, options.signal);
  }

  shutdown(): Promise<void> {
    return this.shutdownPromise ??= this.stop();
  }

  private async stop(): Promise<void> {
    this.stopping = true;
    const child = this.child;
    if (!child) {
      this.closed = true;
      return;
    }
    let acknowledged = false;
    try {
      await this.send(
        {
          jsonrpc: "2.0",
          id: newId("shutdown"),
          method: "$/shutdown",
          params: {
            protocol: EXTENSION_RPC_PROTOCOL,
            contract: { api: KERNEL_API, version: KERNEL_API_VERSION },
            extensionId: this.options.extensionId,
            requestId: newId("req"),
            deadlineMs: Date.now() + 1000,
            traceId: newId("trace"),
            payload: null,
          },
        },
        1000,
      );
      acknowledged = true;
    } catch {
      // fall through to termination
    }
    this.closed = true;
    await new Promise<void>((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        resolve();
      }, 500);
      child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
      if (!acknowledged) child.kill("SIGTERM");
    });
  }

  private send(
    request: RpcRequest,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (this.closed) return Promise.reject(new KernelError("E_PROTOCOL", "transport closed"));
    const child = this.child;
    if (!child) return Promise.reject(new KernelError("E_PROTOCOL", "transport not started"));

    const encoded = `${JSON.stringify(request)}\n`;
    const max = this.options.maxRequestBytes ?? DEFAULT_MAX_REQUEST_BYTES;
    if (Buffer.byteLength(encoded, "utf8") > max) {
      return Promise.reject(
        new KernelError("E_BUDGET_EXCEEDED", `request exceeds ${max} bytes`),
      );
    }

    return new Promise<unknown>((resolve, reject) => {
      let settled = false;
      const settle = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        cleanup();
        fn();
      };
      const timer = setTimeout(() => {
        settle(() => {
          this.cancel(request.id, "timeout");
          reject(new TimeoutError(`extension call timed out after ${timeoutMs}ms`));
        });
      }, timeoutMs);

      const onAbort = (): void => {
        settle(() => {
          this.cancel(request.id, "cancelled");
          reject(new CancelledError("extension call cancelled"));
        });
      };
      signal?.addEventListener("abort", onAbort, { once: true });

      const cleanup = (): void => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        this.pending.delete(request.id);
      };

      this.pending.set(request.id, { resolve, reject, timer, cleanup });
      child.stdin.write(encoded, (error) => {
        if (error) {
          settle(() => reject(new KernelError("E_PROTOCOL", "failed to write to extension", { cause: error })));
        }
      });
    });
  }

  private cancel(requestId: string, reason: string): void {
    const notification: RpcCancelNotification = {
      jsonrpc: "2.0",
      method: "$/cancelRequest",
      params: { requestId, reason },
    };
    try {
      this.child?.stdin.write(`${JSON.stringify(notification)}\n`);
    } catch {
      // process may already be gone
    }
  }

  private onData(chunk: string): void {
    this.buffer += chunk;
    const max = this.options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (Buffer.byteLength(this.buffer, "utf8") > max) {
      const error = new KernelError(
        "E_BUDGET_EXCEEDED",
        `extension response exceeds ${max} bytes`,
      );
      this.failAll(error);
      this.reportCrash(error);
      try { this.child?.kill("SIGTERM"); } catch { /* already gone */ }
      return;
    }
    let index = this.buffer.indexOf("\n");
    while (index >= 0) {
      const line = this.buffer.slice(0, index).trim();
      this.buffer = this.buffer.slice(index + 1);
      if (line.length > 0) this.onLine(line);
      index = this.buffer.indexOf("\n");
    }
  }

  private reportCrash(error: Error): void {
    if (this.stopping || this.crashReported) return;
    this.crashReported = true;
    this.options.onCrash?.(error);
  }

  private onLine(line: string): void {
    if (this.closed) return;
    let message: unknown;
    try {
      message = JSON.parse(line);
    } catch {
      this.failProtocol("extension emitted malformed JSON");
      return;
    }
    const candidate = message as (Partial<RpcResponse> & {
      method?: string;
      params?: { type?: string; data?: Record<string, unknown> };
    }) | null;

    if (candidate?.jsonrpc === "2.0" && candidate.method === "$/event" && !("id" in candidate) &&
        typeof candidate.params?.type === "string") {
      this.options.onEvent?.(candidate.params.type, candidate.params.data ?? {});
      return;
    }

    if (!isRpcResponse(message)) {
      this.failProtocol("malformed extension response");
      return;
    }
    const pending = this.pending.get(message.id);
    if (!pending) return;
    pending.cleanup();
    if ("error" in message) {
      pending.reject(
        new KernelError(
          message.error.code,
          message.error.message,
          { details: message.error.data, retryable: message.error.retryable },
        ),
      );
      return;
    }
    pending.resolve(message.result.value);
  }

  private failProtocol(message: string): void {
    const error = new KernelError("E_INVALID_RESULT", message);
    this.failAll(error);
    this.reportCrash(error);
    try { this.child?.kill("SIGTERM"); } catch { /* already gone */ }
  }

  private failAll(error: Error): void {
    this.closed = true;
    for (const [, pending] of this.pending) {
      pending.cleanup();
      pending.reject(error);
    }
    this.pending.clear();
  }
}

const unavailable = (): never => {
  throw new KernelError(
    "E_PROTOCOL",
    "host callback services are not available to rpc-process modules in contract 0.1",
  );
};

/**
 * Host side for a child process module. A module author calls this once; the
 * kernel speaks the same protocol over stdio.
 */
export function serveProcessModule(module: KernelModule): void {
  const controllers = new Map<string, AbortController>();
  const services: ModuleServices = {
    nowIso: () => new Date().toISOString(),
    emit: (type, data) => {
      write({ jsonrpc: "2.0", method: "$/event", params: { type, data } });
    },
    readSnapshot: async () => unavailable(),
    requestReview: async () => unavailable(),
    discoverPeers: async () => unavailable(),
    connectPeer: async () => unavailable(),
  };

  const rl = createInterface({ input: process.stdin });
  let initialized = false;
  let initializing = false;

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (trimmed.length === 0) return;
    let message: RpcRequest & { method: string };
    try {
      message = JSON.parse(trimmed) as RpcRequest & { method: string };
    } catch {
      return;
    }
    if (!message || message.jsonrpc !== "2.0" || typeof message.method !== "string") return;

    if (message.method === "$/shutdown") {
      void Promise.resolve().then(() => module.shutdown()).then(
        () => {
          respond(message.id, { ok: true, value: null });
          setTimeout(() => process.exit(0), 10);
        },
        (error: unknown) => {
          respondError(message.id, errorCode(error), errorMessage(error));
          setTimeout(() => process.exit(1), 10);
        },
      );
      return;
    }

    if (message.method === "$/initialize") {
      const params = message.params;
      if (!params || params.extensionId !== module.manifest.id) {
        respondError(message.id, "E_PROTOCOL", "extension id mismatch");
        return;
      }
      if (initialized || initializing) {
        respondError(message.id, "E_PROTOCOL", "extension initialization is already in progress or complete");
        return;
      }
      initializing = true;
      const grants = (params as unknown as RpcInitializeParams).grants ?? [];
      void Promise.resolve()
        .then(() => module.init({
          kernelId: (params as unknown as { kernel?: { kernelId?: string } }).kernel?.kernelId ?? "unknown",
          extensionId: module.manifest.id,
          grants: grants as never,
          config: (params as unknown as { config?: Record<string, unknown> }).config ?? {},
          services,
        }))
        .then(() => {
          initialized = true;
          const result: RpcInitializeResult = {
            extensionId: module.manifest.id,
            manifestId: module.manifest.id,
            manifestVersion: module.manifest.version,
            ready: true,
            provides: module.manifest.provides,
          };
          respond(message.id, { ok: true, value: result });
        })
        .catch((error: unknown) => {
          respondError(message.id, errorCode(error), errorMessage(error));
        })
        .finally(() => {
          initializing = false;
        });
      return;
    }

    if (message.method === "$/cancelRequest") {
      const params = message.params as unknown as { requestId?: string };
      if (params.requestId) controllers.get(params.requestId)?.abort();
      return;
    }

    if (!initialized) {
      respondError(message.id, "E_PROTOCOL", "extension not initialized");
      return;
    }

    const controller = new AbortController();
    const requestId = message.params.requestId;
    controllers.set(requestId, controller);
    const context: CallContext = {
      extensionId: module.manifest.id,
      requestId,
      traceId: message.params.traceId,
      deadlineMs: message.params.deadlineMs,
      idempotencyKey: message.params.idempotencyKey,
      signal: controller.signal,
    };

    module
      .handle(message.method, message.params.payload, context)
      .then((value) => respond(message.id, { ok: true, value }))
      .catch((error: unknown) => respondError(message.id, errorCode(error), errorMessage(error)))
      .finally(() => controllers.delete(requestId));
  });
}

function write(message: unknown): void {
  try {
    process.stdout.write(`${JSON.stringify(message)}\n`);
  } catch {
    // parent gone
  }
}

function respond(id: string, result: { ok: true; value: unknown }): void {
  write({ jsonrpc: "2.0", id, result });
}

function respondError(id: string, code: RpcErrorCode, message: string): void {
  write({ jsonrpc: "2.0", id, error: { code, message } });
}

function errorCode(error: unknown): RpcErrorCode {
  if (error instanceof KernelError) return error.code;
  return "E_PROTOCOL";
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
