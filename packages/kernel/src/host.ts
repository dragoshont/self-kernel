import {
  validateManifest,
  type CapabilityCheck,
  type CapabilityGrant,
  type CapabilityRequest,
  type ExtensionManifest,
  type InterfaceId,
  type ObservationEvent,
  type ProtectedResource,
  type RpcInitializeResult,
  type ToolActionOutcome,
  type ToolActionRequest,
} from "@self/contracts";
import { Semaphore, withTimeout } from "./budget.js";
import { CapabilityBroker } from "./capabilities.js";
import { systemClock, type Clock } from "./clock.js";
import { CancelledError, KernelError, TimeoutError } from "./errors.js";
import { ChildProcessTransport, DEFAULT_MAX_RESPONSE_BYTES } from "./rpc.js";
import type {
  CallContext,
  HostOptions,
  InvokeOptions,
  KernelModule,
  ModuleServices,
  ProcessRegistration,
  RegistrationResult,
} from "./types.js";

interface Entry {
  manifest: ExtensionManifest;
  module?: KernelModule;
  transport?: ChildProcessTransport;
  grants: CapabilityGrant[];
  missingRequired: CapabilityRequest[];
  state: "registered" | "active" | "failed" | "stopped";
  lastError?: string;
  protocolFailure?: boolean;
  activation?: Promise<void>;
}

function raceAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const cleanup = (): void => signal.removeEventListener("abort", onAbort);
    const rejectOnce = (error: unknown): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const onAbort = (): void => {
      rejectOnce(
        signal.reason instanceof Error
          ? signal.reason
          : new CancelledError("aborted"),
      );
    };
    // Attach both handlers before observing an already-aborted signal. Late
    // rejections are therefore consumed instead of becoming unhandled when the
    // abort wins the race.
    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      },
      (error: unknown) => rejectOnce(error),
    );
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  });
}

export class ExtensionHost {
  private readonly entries = new Map<string, Entry>();
  private readonly limiters = new Map<string, Semaphore>();
  private readonly activeCalls = new Map<string, { controller: AbortController; runId?: string }>();
  private readonly broker: CapabilityBroker;
  private readonly clock: Clock;
  private shuttingDown = false;

  constructor(private readonly options: HostOptions) {
    this.clock = options.clock ?? systemClock;
    this.broker = new CapabilityBroker(
      {
        kernelId: options.kernelId,
        currentRunId: options.currentRunId,
        workspaceRoot: options.workspaceRoot,
        reviewerIds: options.reviewerIds,
        trustDomain: options.trustDomain,
        peerId: options.peerId,
        nowIso: this.clock.nowIso(),
      },
      options.capabilityPolicy,
    );
  }

  setCurrentRun(runId: string): void {
    this.ensureOpen();
    if (
      this.options.currentRunId &&
      this.options.currentRunId !== runId &&
      [...this.entries.values()].some((entry) => entry.state === "active" || entry.activation)
    ) {
      throw new KernelError(
        "E_DENIED",
        "cannot switch current run while extensions are active; start a new kernel session",
      );
    }
    this.options.currentRunId = runId;
    this.broker.setCurrentRun(runId, this.clock.nowIso());
    for (const entry of this.entries.values()) {
      if (entry.state !== "registered") continue;
      const resolved = this.broker.resolve(entry.manifest);
      entry.grants = resolved.grants;
      entry.missingRequired = resolved.missingRequired;
      this.persist(entry);
    }
  }

  /**
   * Trigger dispatch is exact. With a trigger, only extensions that declare
   * that trigger in `activateOn` are activated. Without one, only extensions
   * that declare at least one event trigger are activated. `"manual"` is
   * never implied by an event or an untriggered sweep: a manual-only
   * extension activates only through an explicit `"manual"` activation or a
   * direct {@link activate} call.
   */
  async activateAll(trigger?: import("@self/contracts").ActivationTrigger): Promise<{
    activated: string[];
    failed: Array<{ extensionId: string; error: string }>;
  }> {
    const activated: string[] = [];
    const failed: Array<{ extensionId: string; error: string }> = [];
    for (const [extensionId, entry] of this.entries) {
      if (entry.state !== "registered") continue;
      const activateOn = entry.manifest.lifecycle.activateOn;
      if (trigger === undefined) {
        if (!activateOn.some((declared) => declared !== "manual")) continue;
      } else if (!activateOn.includes(trigger)) {
        continue;
      }
      try {
        await this.activate(extensionId);
        activated.push(extensionId);
      } catch (error) {
        failed.push({
          extensionId,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    return { activated, failed };
  }

  registerModule(module: KernelModule): RegistrationResult {
    this.ensureOpen();
    const manifest = this.validate(module.manifest);
    if (this.entries.has(manifest.id)) {
      throw new KernelError("E_DUPLICATE", `extension ${manifest.id} already registered`);
    }
    const resolved = this.broker.resolve(manifest);
    const entry: Entry = {
      manifest,
      module,
      grants: resolved.grants,
      missingRequired: resolved.missingRequired,
      state: "registered",
    };
    this.entries.set(manifest.id, entry);
    this.persist(entry);
    this.emit(manifest.id, "extension.registered", {
      version: manifest.version,
      grants: resolved.grants.length,
      missingRequired: resolved.missingRequired.length,
    });
    return {
      extensionId: manifest.id,
      ...structuredClone(resolved),
    };
  }

  registerProcess(registration: ProcessRegistration): RegistrationResult {
    this.ensureOpen();
    const manifest = this.validate(registration.manifest);
    if (manifest.runtime.kind !== "rpc-process") {
      throw new KernelError(
        "E_PROTOCOL",
        "registerProcess requires runtime.kind rpc-process",
      );
    }
    if (
      JSON.stringify(registration.command) !==
      JSON.stringify(manifest.runtime.command)
    ) {
      throw new KernelError(
        "E_UNSUPPORTED_CONTRACT",
        "rpc-process registration command does not match the manifest",
      );
    }
    if (manifest.requires.length > 0) {
      throw new KernelError(
        "E_UNSUPPORTED_SEMANTICS",
        "rpc-process host callback services are unavailable in contract 0.1",
        { details: { requires: manifest.requires } },
      );
    }
    if (this.entries.has(manifest.id)) {
      throw new KernelError("E_DUPLICATE", `extension ${manifest.id} already registered`);
    }
    const resolved = this.broker.resolve(manifest);
    const entry: Entry = {
      manifest,
      transport: new ChildProcessTransport({
        command: registration.command,
        cwd: registration.cwd ?? manifest.runtime.cwd,
        env: { ...manifest.runtime.env, ...registration.env },
        extensionId: manifest.id,
        maxRequestBytes: manifest.limits.maxRequestBytes,
        // Retain the old conservative request-based cap for existing manifests.
        maxResponseBytes: manifest.limits.maxResponseBytes ?? Math.min(
          manifest.limits.maxRequestBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
          DEFAULT_MAX_RESPONSE_BYTES,
        ),
        onCrash: (error) => this.markFailed(manifest.id, error),
        onEvent: (type, data) => this.emit(manifest.id, type, data),
      }),
      grants: resolved.grants,
      missingRequired: resolved.missingRequired,
      state: "registered",
    };
    this.entries.set(manifest.id, entry);
    this.persist(entry);
    this.emit(manifest.id, "extension.registered", {
      version: manifest.version,
      runtime: "rpc-process",
      grants: resolved.grants.length,
      missingRequired: resolved.missingRequired.length,
    });
    return {
      extensionId: manifest.id,
      ...structuredClone(resolved),
    };
  }

  async activate(extensionId: string): Promise<void> {
    this.ensureOpen();
    const entry = this.requireEntry(extensionId);
    if (entry.state === "active") return;
    if (entry.activation) return entry.activation;
    const activation = Promise.resolve().then(() => this.activateEntry(extensionId, entry));
    entry.activation = activation;
    try {
      await activation;
    } finally {
      entry.activation = undefined;
    }
  }

  private async activateEntry(extensionId: string, entry: Entry): Promise<void> {
    // An activation queued before shutdown but not yet started fails cleanly
    // here: module init must never begin while the host is closing.
    this.ensureOpen();
    if (entry.missingRequired.length > 0) {
      const error = new KernelError(
        "E_CAPABILITY_DENIED",
        `extension ${extensionId} is missing required capabilities`,
        {
          details: {
            missingRequired: entry.missingRequired,
          },
        },
      );
      this.markFailed(extensionId, error);
      throw error;
    }

    let initializing: KernelModule | undefined;
    try {
      if (entry.manifest.runtime.kind === "wasm-component") {
        throw new KernelError(
          "E_UNSUPPORTED_TRUST_CLASS",
          "confined-wasm runtime is not implemented; refusing to treat it as trusted",
        );
      }
      if (entry.manifest.provides.some((id) => id !== "policy.evaluate.v1")) {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          "extension dispatch for tool execution and review results is unavailable in contract 0.1",
        );
      }

      if (entry.manifest.runtime.kind === "rpc-process") {
        const transport = entry.transport;
        if (!transport) throw new KernelError("E_PROTOCOL", "process transport missing");
        const result: RpcInitializeResult = await transport.start({
          extensionId,
          kernel: { kernelId: this.options.kernelId },
          grants: entry.grants.map((grant) => ({
            capability: grant.capability,
            scope: grant.scope,
            grantedAt: grant.grantedAt,
            expiresAt: grant.expiresAt,
          })),
          config: {},
        });
        const expected = [...entry.manifest.provides].sort();
        const actual = [...result.provides].sort();
        if (JSON.stringify(expected) !== JSON.stringify(actual)) {
          throw new KernelError(
            "E_PROTOCOL",
            `extension registered interfaces ${actual.join(",")} but manifest declares ${expected.join(",")}`,
          );
        }
      } else {
        const module = entry.module;
        if (!module) throw new KernelError("E_PROTOCOL", "in-process module missing");
        initializing = module;
        await withTimeout(
          module.init({
            kernelId: this.options.kernelId,
            extensionId,
            grants: structuredClone(entry.grants),
            config: {},
            services: this.services(entry),
          }),
          entry.manifest.limits.decisionTimeoutMs,
          undefined,
          `extension ${extensionId} activation`,
        );
      }

      entry.state = "active";
      entry.lastError = undefined;
      entry.protocolFailure = false;
      this.persist(entry);
      this.emit(extensionId, "extension.activated", {});
    } catch (error) {
      if (initializing) {
        try {
          await withTimeout(Promise.resolve().then(() => initializing!.shutdown()), 1_000,
            undefined, `extension ${extensionId} failed activation cleanup`);
        } catch { /* preserve the activation error */ }
      }
      this.markFailed(extensionId, error);
      throw error;
    }
  }

  async deactivate(extensionId: string): Promise<void> {
    const entry = this.requireEntry(extensionId);
    // Join an activation in flight before deciding: deactivating must not
    // strand a half-initialized extension that flips to active afterwards.
    if (entry.activation) await entry.activation.catch(() => undefined);
    if (entry.state !== "active") return;
    try {
      if (entry.transport) {
        await entry.transport.shutdown();
      } else if (entry.module) {
        await withTimeout(
          entry.module.shutdown(),
          Math.min(entry.manifest.limits.decisionTimeoutMs, 1000),
          undefined,
          `extension ${extensionId} shutdown`,
        );
      }
    } finally {
      entry.state = "stopped";
      this.persist(entry);
      this.emit(extensionId, "extension.stopped", {});
    }
  }

  async shutdown(): Promise<void> {
    this.shuttingDown = true;
    this.cancelAll("kernel shutdown");
    // Contract 0.1 cannot cancel an in-process init, so shutdown joins every
    // activation in flight. An activation queued but not yet started fails
    // cleanly in activateEntry; one already awaiting module init finishes
    // before the caller closes the store those services are bound to.
    const inFlight = [...this.entries.values()]
      .map((entry) => entry.activation)
      .filter((activation): activation is Promise<void> => activation !== undefined);
    await Promise.allSettled(inFlight);
    for (const id of [...this.entries.keys()]) {
      try {
        await this.deactivate(id);
      } catch {
        // continue shutting down the rest
      }
    }
    // A failed activation can still have left a live child process behind.
    // transport.shutdown() is idempotent; joining it guarantees no child
    // outlives the store.
    for (const entry of this.entries.values()) {
      if (!entry.transport) continue;
      try {
        await entry.transport.shutdown();
      } catch {
        // already stopping or already gone
      }
    }
  }

  cancelRun(runId: string, reason: string): void {
    for (const call of this.activeCalls.values()) {
      if (call.runId === runId) call.controller.abort(new CancelledError(reason));
    }
  }

  cancelAll(reason: string): void {
    for (const { controller } of this.activeCalls.values()) {
      controller.abort(new CancelledError(reason));
    }
  }

  listRegisteredProviders(interfaceId: InterfaceId): Array<{
    extensionId: string;
    state: Entry["state"];
    manifest: ExtensionManifest;
    protocolFailure?: boolean;
  }> {
    return [...this.entries.values()]
      .filter((entry) => entry.manifest.provides.includes(interfaceId))
      .sort((a, b) => {
        const priorityA = a.manifest.priority ?? 100;
        const priorityB = b.manifest.priority ?? 100;
        return priorityA === priorityB
          ? a.manifest.id.localeCompare(b.manifest.id)
          : priorityA - priorityB;
      })
      .map((entry) => ({
        extensionId: entry.manifest.id,
        state: entry.state,
        manifest: structuredClone(entry.manifest),
        protocolFailure: entry.protocolFailure,
      }));
  }

  listProviders(interfaceId: InterfaceId): string[] {
    return [...this.entries.values()]
      .filter(
        (entry) =>
          entry.state === "active" && entry.manifest.provides.includes(interfaceId),
      )
      .sort((a, b) => {
        const priorityA = a.manifest.priority ?? 100;
        const priorityB = b.manifest.priority ?? 100;
        return priorityA === priorityB
          ? a.manifest.id.localeCompare(b.manifest.id)
          : priorityA - priorityB;
      })
      .map((entry) => entry.manifest.id);
  }

  getManifest(extensionId: string): ExtensionManifest {
    return structuredClone(this.requireEntry(extensionId).manifest);
  }

  getGrants(extensionId: string): CapabilityGrant[] {
    return structuredClone(this.requireEntry(extensionId).grants);
  }

  isActive(extensionId: string): boolean {
    return this.entries.get(extensionId)?.state === "active";
  }

  async invoke(
    extensionId: string,
    interfaceId: InterfaceId,
    payload: unknown,
    options: InvokeOptions = {},
  ): Promise<unknown> {
    this.ensureOpen();
    const entry = this.requireEntry(extensionId);
    if (entry.state !== "active") {
      throw new KernelError("E_NOT_ACTIVE", `extension ${extensionId} is not active`);
    }
    if (!entry.manifest.provides.includes(interfaceId)) {
      throw new KernelError(
        "E_PROTOCOL",
        `extension ${extensionId} does not provide ${interfaceId}`,
      );
    }
    let encoded: string;
    try {
      const json = JSON.stringify(payload);
      if (json === undefined) {
        throw new Error("payload is not JSON serializable");
      }
      encoded = json;
    } catch (error) {
      throw new KernelError("E_INVALID_RESULT", "extension request is not JSON serializable", {
        cause: error,
      });
    }
    const maxRequestBytes = entry.manifest.limits.maxRequestBytes ?? 1024 * 1024;
    if (Buffer.byteLength(encoded, "utf8") > maxRequestBytes) {
      throw new KernelError(
        "E_BUDGET_EXCEEDED",
        `extension request exceeds ${maxRequestBytes} bytes`,
      );
    }

    const limiter =
      this.limiters.get(extensionId) ??
      new Semaphore(
        entry.manifest.limits.maxConcurrentDecisions,
        entry.manifest.limits.maxConcurrentDecisions,
      );
    this.limiters.set(extensionId, limiter);
    const controller = new AbortController();
    const callId = `${extensionId}:${interfaceId}:${Date.now()}:${Math.random()}`;
    const runId = options.runId ?? this.options.currentRunId;
    this.activeCalls.set(callId, { controller, runId });
    const onAbort = (): void => {
      controller.abort(options.signal?.reason);
    };
    options.signal?.addEventListener("abort", onAbort, { once: true });
    if (options.signal?.aborted) onAbort();

    const timeoutMs =
      options.timeoutMs ??
      entry.manifest.limits.decisionTimeoutMs ??
      this.options.defaultDecisionTimeoutMs ??
      5000;
    const timer = setTimeout(() => {
      controller.abort(new TimeoutError(`extension call timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const context: CallContext = {
      extensionId,
      requestId: callId,
      traceId: options.traceId ?? callId,
      deadlineMs: Date.now() + timeoutMs,
      idempotencyKey: options.idempotencyKey,
      signal: controller.signal,
      runId,
    };

    let release: (() => void) | undefined;
    try {
      release = await limiter.acquire(controller.signal);
      controller.signal.throwIfAborted();
      if (entry.state !== "active") {
        throw new KernelError("E_NOT_ACTIVE", `extension ${extensionId} is not active`);
      }
      if (entry.transport) {
        return await entry.transport.request(interfaceId, JSON.parse(encoded), {
          timeoutMs: Math.max(1, context.deadlineMs - Date.now()),
          signal: controller.signal,
          idempotencyKey: options.idempotencyKey,
          traceId: context.traceId,
        });
      }
      const module = entry.module;
      if (!module) throw new KernelError("E_PROTOCOL", "module missing");
      return await raceAbort(
        Promise.resolve(module.handle(interfaceId, JSON.parse(encoded), context)),
        controller.signal,
      );
    } catch (error) {
      if (error instanceof TimeoutError || controller.signal.reason instanceof TimeoutError) {
        const timeout =
          controller.signal.reason instanceof TimeoutError
            ? controller.signal.reason
            : error as TimeoutError;
        this.emit(extensionId, "extension.call_timeout", {
          interfaceId,
          timeoutMs,
        });
        throw timeout;
      }
      if (controller.signal.aborted || error instanceof CancelledError) {
        this.emit(extensionId, "extension.call_cancelled", { interfaceId });
        if (error instanceof CancelledError) throw error;
        throw new CancelledError(
          error instanceof Error ? error.message : "extension call cancelled",
        );
      }
      if (error instanceof KernelError) throw error;
      const wrapped = new KernelError("E_PROTOCOL", "extension crashed", {
        cause: error,
      });
      this.markFailed(extensionId, wrapped);
      throw wrapped;
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onAbort);
      this.activeCalls.delete(callId);
      release?.();
    }
  }

  async observeToolOutcome(
    action: ToolActionRequest,
    outcome: ToolActionOutcome,
  ): Promise<void> {
    for (const entry of [...this.entries.values()].sort((a, b) =>
      a.manifest.id.localeCompare(b.manifest.id),
    )) {
      if (entry.state !== "active" || !entry.module?.afterTool) continue;
      try {
        await withTimeout(
          Promise.resolve(entry.module.afterTool(structuredClone(action), structuredClone(outcome))),
          entry.manifest.limits.decisionTimeoutMs,
          undefined,
          `extension ${entry.manifest.id} post-tool observation`,
        );
      } catch (error) {
        this.emit(entry.manifest.id, "observation.tool_after_failed", {
          actionId: action.actionId,
          reason: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }

  checkCapability(
    extensionId: string,
    capability: string,
    resource: ProtectedResource,
  ): CapabilityCheck {
    return structuredClone(this.broker.check(
      this.requireEntry(extensionId).grants,
      capability,
      resource,
      this.clock.nowIso(),
    ));
  }

  private validate(manifest: ExtensionManifest): ExtensionManifest {
    const result = validateManifest(manifest);
    if (!result.ok) {
      throw new KernelError("E_UNSUPPORTED_CONTRACT", "invalid extension manifest", {
        details: result.issues,
      });
    }
    return structuredClone(result.manifest);
  }

  private requireEntry(extensionId: string): Entry {
    const entry = this.entries.get(extensionId);
    if (!entry) {
      throw new KernelError("E_NOT_ACTIVE", `unknown extension ${extensionId}`);
    }
    return entry;
  }

  private ensureOpen(): void {
    if (this.shuttingDown) {
      throw new KernelError("E_PROTOCOL", "extension host is shutting down");
    }
  }

  private services(entry: Entry): ModuleServices {
    const requireGrant = (capability: string, resource: ProtectedResource): CapabilityGrant => {
      const check = this.broker.check(entry.grants, capability, resource, this.clock.nowIso());
      if (!check.ok) throw new KernelError("E_CAPABILITY_DENIED", check.reason);
      return check.grant;
    };
    return {
      nowIso: () => {
        this.ensureOpen();
        requireGrant("clock.read", { kind: "kernel", kernelId: this.options.kernelId });
        return this.clock.nowIso();
      },
      emit: (type, data) => {
        this.ensureOpen();
        requireGrant("observation.emit", { kind: "own-events", extensionId: entry.manifest.id });
        this.emit(entry.manifest.id, type, data);
      },
      readSnapshot: async (digest, path) => {
        this.ensureOpen();
        const currentRunId = this.options.currentRunId ?? "";
        if (!this.options.store.snapshotBelongsToRun(digest, currentRunId)) {
          throw new KernelError(
            "E_CAPABILITY_DENIED",
            "snapshot is not bound to the current run",
          );
        }
        requireGrant("artifact.read", {
          kind: "snapshot",
          digest,
          runId: currentRunId,
        });
        return this.options.artifacts.readFile(digest, path);
      },
      requestReview: async (request) => {
        this.ensureOpen();
        const reviewerIds = this.options.reviewerIds ?? [];
        const grant = requireGrant("review.request", {
          kind: "reviewers",
          reviewerIds,
        });
        const trustDomain = grant.scope.kind === "reviewers" ? grant.scope.trustDomain : undefined;
        if (trustDomain && request.peerTrustDomain && request.peerTrustDomain !== trustDomain) {
          throw new KernelError("E_CAPABILITY_DENIED", "reviewer trust domain is outside the grant");
        }
        return this.options.review.requestReview(
          { ...request, peerTrustDomain: trustDomain ?? request.peerTrustDomain },
          { allowedReviewerIds: [...reviewerIds] },
        );
      },
      discoverPeers: async () => {
        this.ensureOpen();
        requireGrant("peer.discover", {
          kind: "trust-domain",
          trustDomain: this.options.trustDomain ?? "",
        });
        return this.options.peers?.discover() ?? [];
      },
      connectPeer: async (peerId) => {
        this.ensureOpen();
        requireGrant("peer.connect", {
          kind: "paired-peer",
          peerId,
        });
        if (!this.options.peers) {
          throw new KernelError("E_PROTOCOL", "no peer adapter configured");
        }
        return this.options.peers.connect(peerId);
      },
    };
  }

  private markFailed(extensionId: string, error: unknown): void {
    const entry = this.entries.get(extensionId);
    if (!entry) return;
    entry.state = "failed";
    entry.lastError = error instanceof Error ? error.message : String(error);
    if (error instanceof KernelError && error.code === "E_INVALID_RESULT") {
      entry.protocolFailure = true;
    }
    this.persist(entry);
    this.emit(extensionId, "extension.failed", {
      error: entry.lastError,
      code: error instanceof KernelError ? error.code : "E_PROTOCOL",
    });
    if (entry.transport) {
      void entry.transport.shutdown().catch(() => undefined);
    }
  }

  private persist(entry: Entry): void {
    this.options.store.upsertExtension({
      id: entry.manifest.id,
      version: entry.manifest.version,
      manifestJson: JSON.stringify(entry.manifest),
      grantsJson: JSON.stringify(entry.grants),
      state: entry.state,
      activatedAt: entry.state === "active" ? this.clock.nowIso() : undefined,
      lastError: entry.lastError,
    });
  }

  private emit(
    extensionId: string,
    type: string,
    data: Record<string, unknown>,
  ): void {
    const event: ObservationEvent = {
      type,
      at: this.clock.nowIso(),
      extensionId,
      runId: this.options.currentRunId,
      data,
    };
    this.options.store.appendEvent({
      at: event.at,
      runId: event.runId,
      extensionId: event.extensionId,
      type: event.type,
      data: event.data,
    });
    try {
      this.options.observations?.emit(event);
    } catch {
      // Observation is non-authoritative and may never change a kernel result.
    }
  }
}
