import {
  type ExtensionManifest,
  type PolicyDecision,
  type ToolActionOutcome,
  type ToolActionRequest,
} from "@self/contracts";
import {
  KernelError,
  type CallContext,
  type KernelModule,
  type ModuleInitContext,
} from "@self/kernel";
import activatePinned, {
  PINNED_REVISION,
  type PiApi,
  type PiToolEvent,
} from "./pinned/pi-extension.js";

const SUPPORTED_SURFACE = new Set([
  "session:start",
  "tool:before",
  "tool:after",
]);

const UNSUPPORTED_SURFACE = [
  "message:transform",
  "tool:replace",
  "stream:chunk",
];

export const PI_ADAPTER_MANIFEST: ExtensionManifest = {
  manifestVersion: "0.1",
  id: "org.self.pi-bounded-adapter",
  version: "0.1.0",
  description: "Bounded adapter for one pinned Pi extension (veto + observation only)",
  classification: "authorization",
  priority: 20,
  contract: {
    api: "self.kernel",
    range: ">=0.1.0 <0.2.0",
    profile: "milestone-policy.v1",
  },
  runtime: {
    kind: "foreign-adapter",
    host: "pi",
    pinnedRevision: PINNED_REVISION,
    adapter: "pi-bounded.v1",
    trustClass: "foreign-adapter",
  },
  provides: ["policy.evaluate.v1"],
  requires: [],
  permissions: { required: [], optional: [] },
  lifecycle: {
    activateOn: ["run.start", "milestone.propose"],
    reloadDuringRun: false,
  },
  failure: { crash: "deny", decisionTimeout: "deny", protocolError: "deny" },
  limits: { decisionTimeoutMs: 1000, maxConcurrentDecisions: 4 },
  adapter: {
    host: "pi",
    pinnedRevision: PINNED_REVISION,
    supportedSurface: [...SUPPORTED_SURFACE],
    unsupportedSurface: [...UNSUPPORTED_SURFACE],
  },
  provenance: {
    license: "Apache-2.0",
    sourceRevision: PINNED_REVISION,
    artifactDigest: "sha256:1ce7bdab7b2c6f61d39824d1ff64a956725c995413ecc5a2aa7738e2119fec68",
  },
};

export interface PiAdapterOptions {
  /** Defaults to the pinned fixture source. */
  activate?: (pi: PiApi) => void | Promise<void>;
  /** Required when replacing the default fixture; records the exact source revision. */
  pinnedRevision?: string;
  /** Required with a replacement source; lowercase SHA-256 in `sha256:<hex>` form. */
  artifactDigest?: string;
  maxActionBytes?: number;
  onLog?: (message: string) => void;
}

export interface PiAdapter extends KernelModule {
  afterTool(action: ToolActionRequest, outcome: ToolActionOutcome): Promise<void>;
  registeredHooks(): string[];
}

/**
 * Translates a documented subset of Pi's hook API.
 *
 * Preserved: a `tool:before` veto is evaluated BEFORE the protected effect and
 * becomes a kernel deny.
 * Not preserved: message transformation, tool replacement and streaming hooks.
 * Those fail activation instead of being downgraded to observations.
 */
export function createPiAdapter(options: PiAdapterOptions = {}): PiAdapter {
  if (
    options.activate &&
    (!options.pinnedRevision ||
      !/^sha256:[0-9a-f]{64}$/.test(options.artifactDigest ?? ""))
  ) {
    throw new KernelError(
      "E_UNSUPPORTED_CONTRACT",
      "a replacement Pi source must declare a pinnedRevision and artifactDigest",
    );
  }
  const handlers = new Map<string, Array<(event: unknown) => unknown>>();
  const unsupported = new Set<string>();
  const maxActionBytes = options.maxActionBytes ?? 64 * 1024;
  const pinnedRevision = options.pinnedRevision ?? PINNED_REVISION;
  const manifest: ExtensionManifest = {
    ...PI_ADAPTER_MANIFEST,
    runtime: {
      ...PI_ADAPTER_MANIFEST.runtime,
      kind: "foreign-adapter",
      host: "pi",
      adapter: "pi-bounded.v1",
      pinnedRevision,
      trustClass: "foreign-adapter",
    },
    adapter: {
      ...PI_ADAPTER_MANIFEST.adapter!,
      pinnedRevision,
    },
    provenance: {
      ...PI_ADAPTER_MANIFEST.provenance,
      license: options.activate ? "UNSPECIFIED" : PI_ADAPTER_MANIFEST.provenance.license,
      sourceRevision: pinnedRevision,
      artifactDigest:
        options.artifactDigest ?? PI_ADAPTER_MANIFEST.provenance.artifactDigest,
    },
  };
  let initialized = false;

  const log = (message: string): void => options.onLog?.(message);

  return {
    manifest,

    async init(_context: ModuleInitContext): Promise<void> {
      handlers.clear();
      unsupported.clear();
      const api: PiApi = {
        on(event, handler) {
          if (!SUPPORTED_SURFACE.has(event)) unsupported.add(event);
          const list = handlers.get(event) ?? [];
          list.push(handler);
          handlers.set(event, list);
        },
        log,
      };
      await (options.activate ?? activatePinned)(api);
      if (unsupported.size > 0) {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          `Pi hooks are not supported by the bounded adapter: ${[...unsupported].join(", ")}`,
          { details: { unsupported: [...unsupported] } },
        );
      }
      for (const handler of handlers.get("session:start") ?? []) {
        try {
          await Promise.resolve(handler({}));
        } catch (error) {
          throw new KernelError("E_PROTOCOL", "Pi session:start handler threw", {
            cause: error,
          });
        }
      }
      initialized = true;
    },

    async handle(
      interfaceId: string,
      payload: unknown,
      call: CallContext,
    ): Promise<unknown> {
      if (interfaceId !== "policy.evaluate.v1") {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          `Pi adapter does not implement ${interfaceId}`,
        );
      }
      if (!initialized) {
        throw new KernelError("E_NOT_ACTIVE", "Pi adapter is not initialized");
      }
      if (call.signal.aborted) {
        throw new KernelError("E_CANCELLED", "Pi adapter evaluation cancelled");
      }

      const request = payload as Record<string, unknown> | null;
      if (!request || typeof request !== "object" || request.kind !== "tool") {
        return { kind: "allow", reason: "Pi adapter only authorizes tool actions" } satisfies PolicyDecision;
      }

      const action = request.action as ToolActionRequest | undefined;
      if (
        !action ||
        typeof action !== "object" ||
        typeof action.actionId !== "string" ||
        typeof action.kind !== "string" ||
        !action.payload ||
        typeof action.payload !== "object"
      ) {
        throw new KernelError("E_INVALID_RESULT", "malformed tool action");
      }

      const size = Buffer.byteLength(JSON.stringify(action.payload), "utf8");
      if (size > maxActionBytes) {
        throw new KernelError(
          "E_BUDGET_EXCEEDED",
          `tool action payload ${size} exceeds ${maxActionBytes} bytes`,
        );
      }

      const event: PiToolEvent & { toolCallId: string } = {
        tool: action.kind,
        input: action.payload,
        toolCallId: action.actionId,
      };
      for (const handler of handlers.get("tool:before") ?? []) {
        if (call.signal.aborted) {
          throw new KernelError("E_CANCELLED", "Pi adapter evaluation cancelled");
        }
        let result: unknown;
        try {
          // A foreign host may return a Promise even if the pinned fixture does
          // not. Await it so a rejection cannot silently become a pass-through
          // object with no `block` property.
          result = await Promise.resolve(handler(event));
        } catch (error) {
          if (error instanceof KernelError) throw error;
          throw new KernelError("E_PROTOCOL", "Pi tool:before handler threw", {
            cause: error,
          });
        }
        if (call.signal.aborted) {
          throw new KernelError("E_CANCELLED", "Pi adapter evaluation cancelled");
        }
        if (result === undefined || result === null) continue;
        if (typeof result !== "object" || Array.isArray(result)) {
          throw new KernelError(
            "E_INVALID_RESULT",
            "Pi tool:before handler must return an object or undefined",
          );
        }
        const record = result as Record<string, unknown>;
        const unknownKeys = Object.keys(record).filter(
          (key) => key !== "block" && key !== "reason",
        );
        if (unknownKeys.length > 0) {
          throw new KernelError(
            "E_INVALID_RESULT",
            `Pi tool:before result has unknown keys: ${unknownKeys.join(", ")}`,
          );
        }
        if (record.reason !== undefined && typeof record.reason !== "string") {
          throw new KernelError(
            "E_INVALID_RESULT",
            "Pi tool:before reason must be a string",
          );
        }
        if (record.block === true) {
          return {
            kind: "deny",
            reason:
              typeof record.reason === "string"
                ? record.reason
                : "blocked by pinned Pi extension",
            code: "pi_veto",
          } satisfies PolicyDecision;
        }
        if (record.block !== false && record.block !== undefined) {
          throw new KernelError(
            "E_INVALID_RESULT",
            "Pi tool:before block must be a boolean",
          );
        }
      }

      return { kind: "allow" } satisfies PolicyDecision;
    },

    async afterTool(
      action: ToolActionRequest,
      outcome: ToolActionOutcome,
    ): Promise<void> {
      const event: PiToolEvent = { tool: action.kind, input: action.payload };
      for (const handler of handlers.get("tool:after") ?? []) {
        try {
          await Promise.resolve(handler({ ...event, outcome }));
        } catch {
          log("Pi tool:after handler threw; observation dropped");
        }
      }
    },

    registeredHooks(): string[] {
      return [...handlers.keys()].sort();
    },

    async shutdown(): Promise<void> {
      initialized = false;
      handlers.clear();
    },
  };
}

export interface HeadlessPiAdapterOptions<Api extends object> {
  activate: (pi: Api) => void | Promise<void>;
  pinnedRevision: string;
  artifactDigest: string;
  license: string;
}

/**
 * Adapt a native Pi extension that uses only the non-interactive tool_call
 * veto. Reject unimplemented APIs, events, edits to input and other results.
 */
export function createHeadlessPiAdapter<Api extends object>(
  options: HeadlessPiAdapterOptions<Api>,
): PiAdapter {
  const context = boundedPiObject({ hasUI: false }, "context");
  const adapter = createPiAdapter({
    pinnedRevision: options.pinnedRevision,
    artifactDigest: options.artifactDigest,
    async activate(legacy) {
      const api = boundedPiObject({
        on(event: string, handler: (event: unknown, context: unknown) => unknown) {
          if (event !== "tool_call") {
            throw new KernelError("E_UNSUPPORTED_SEMANTICS", `unsupported native Pi hook: ${event}`);
          }
          let subscribed = true;
          legacy.on("tool:before", async (raw) => {
            if (!subscribed) return undefined;
            const { tool, input, toolCallId } = raw as PiToolEvent & { toolCallId: string };
            const before = JSON.stringify(input);
            const result = await handler({
              type: "tool_call",
              toolName: tool === "shell" ? "bash" : tool,
              toolCallId,
              input,
            }, context);
            if (JSON.stringify(input) !== before) {
              throw new KernelError("E_UNSUPPORTED_SEMANTICS", "native Pi input edits are unsupported");
            }
            return result;
          });
          return () => { subscribed = false; };
        },
      }, "extension API");
      // An upstream factory declares the full SDK type. The facade rejects
      // unsupported surface at runtime so it cannot silently change behavior.
      await options.activate(api as unknown as Api);
    },
  });
  return {
    ...adapter,
    manifest: {
      ...adapter.manifest,
      adapter: {
        ...adapter.manifest.adapter!,
        supportedSurface: ["tool_call"],
        unsupportedSurface: ["tool_result", "tool_input_mutation", "interactive_ui"],
      },
      provenance: { ...adapter.manifest.provenance, license: options.license },
    },
  };
}

function boundedPiObject<T extends object>(surface: T, label: string): T {
  return new Proxy(Object.freeze(surface), {
    get(target, key, receiver) {
      if (!Object.hasOwn(target, key)) {
        throw new KernelError("E_UNSUPPORTED_SEMANTICS", `unsupported Pi ${label} field: ${String(key)}`);
      }
      return Reflect.get(target, key, receiver);
    },
  });
}
