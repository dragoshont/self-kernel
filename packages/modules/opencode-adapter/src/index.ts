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
  type OpenCodeEvaluateHandler,
  type OpenCodePermissionEvaluation,
  type OpenCodePlugin,
  type OpenCodePluginCtx,
} from "./pinned/opencode-plugin.js";

/**
 * The single hook name the bounded adapter drives. Anything a plugin registers
 * outside this surface is rejected at activation rather than downgraded.
 */
const SUPPORTED_SURFACE = ["permission.evaluate"] as const;

const UNSUPPORTED_SURFACE = [
  "tool.execute.before",
  "tool.execute.after",
  "chat.message",
  "shell.create.before",
  "permission.ask",
] as const;

/**
 * Translates a documented subset of OpenCode's plugin permission-evaluation
 * surface (`ctx.permission.hook("evaluate", ...)`) into the kernel's
 * `policy.evaluate.v1`.
 *
 * Preserved: a plugin that sets `event.effect = "deny"` on an evaluate event is
 * enforced BEFORE the protected effect and becomes a kernel deny.
 *
 * Not preserved: tool/chat/shell hooks and the interactive `ask` escalation.
 * `ask` has no representation in the kernel's allow/deny model, so an `ask`
 * outcome fails closed (an E_UNSUPPORTED_SEMANTICS protocol error, which the
 * manifest maps to a deny) instead of being silently reinterpreted as allow.
 */
export function createOpenCodeAdapter(options: OpenCodeAdapterOptions = {}): OpenCodeAdapter {
  if (
    options.activate &&
    (!options.pinnedRevision || !/^sha256:[0-9a-f]{64}$/.test(options.artifactDigest ?? ""))
  ) {
    throw new KernelError(
      "E_UNSUPPORTED_CONTRACT",
      "a replacement OpenCode plugin must declare a pinnedRevision and artifactDigest",
    );
  }
  const handlers: OpenCodeEvaluateHandler[] = [];
  const unsupported = new Set<string>();
  const observations: ToolActionOutcome[] = [];
  const maxActionBytes = options.maxActionBytes ?? 64 * 1024;
  const pinnedRevision = options.pinnedRevision ?? PINNED_REVISION;
  const log = (message: string): void => options.onLog?.(message);

  const manifest: ExtensionManifest = {
    ...OPENCODE_ADAPTER_MANIFEST,
    runtime: {
      ...OPENCODE_ADAPTER_MANIFEST.runtime,
      kind: "foreign-adapter",
      host: "opencode",
      adapter: "opencode-bounded.v1",
      pinnedRevision,
      trustClass: "foreign-adapter",
    },
    adapter: {
      ...OPENCODE_ADAPTER_MANIFEST.adapter!,
      pinnedRevision,
    },
    provenance: {
      ...OPENCODE_ADAPTER_MANIFEST.provenance,
      license: options.activate ? "UNSPECIFIED" : OPENCODE_ADAPTER_MANIFEST.provenance.license,
      sourceRevision: pinnedRevision,
      artifactDigest:
        options.artifactDigest ?? OPENCODE_ADAPTER_MANIFEST.provenance.artifactDigest,
    },
  };
  let initialized = false;

  const context: OpenCodePluginCtx = {
    permission: {
      async hook(name, handler) {
        if (name !== "evaluate") {
          unsupported.add(`permission.${String(name)}`);
          throw new KernelError(
            "E_UNSUPPORTED_SEMANTICS",
            `OpenCode permission hook "${String(name)}" is not supported by the bounded adapter`,
          );
        }
        if (typeof handler !== "function") {
          throw new KernelError("E_PROTOCOL", "OpenCode permission.evaluate hook is not a function");
        }
        handlers.push(handler);
      },
    },
  };
  // Reject any access to an OpenCode context surface the bounded adapter does
  // not drive, so a foreign plugin cannot silently reach unsupported behaviour.
  const guardedContext = new Proxy(context, {
    get(target, key, receiver) {
      if (key !== "permission") {
        unsupported.add(String(key));
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          `OpenCode plugin context surface "${String(key)}" is not supported by the bounded adapter`,
        );
      }
      return Reflect.get(target, key, receiver);
    },
  });

  return {
    manifest,

    async init(_context: ModuleInitContext): Promise<void> {
      handlers.length = 0;
      unsupported.clear();
      observations.length = 0;
      if (options.activate) await options.activate(guardedContext);
      else await activatePinned.setup(guardedContext);
      if (unsupported.size > 0) {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          `OpenCode hooks are not supported by the bounded adapter: ${[...unsupported].join(", ")}`,
          { details: { unsupported: [...unsupported] } },
        );
      }
      if (handlers.length === 0) {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          "OpenCode plugin registered no permission.evaluate hook",
        );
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
          `OpenCode adapter does not implement ${interfaceId}`,
        );
      }
      if (!initialized) {
        throw new KernelError("E_NOT_ACTIVE", "OpenCode adapter is not initialized");
      }
      if (call.signal.aborted) {
        throw new KernelError("E_CANCELLED", "OpenCode adapter evaluation cancelled");
      }

      const request = payload as Record<string, unknown> | null;
      if (!request || typeof request !== "object" || request.kind !== "tool") {
        return {
          kind: "allow",
          reason: "OpenCode adapter only authorizes tool actions",
        } satisfies PolicyDecision;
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
      const runId = typeof request.runId === "string" ? request.runId : "unknown";

      const resources = toResources(action);
      const metadata = { kind: action.kind };
      const size = Buffer.byteLength(
        JSON.stringify({ resources, metadata }),
        "utf8",
      );
      if (size > maxActionBytes) {
        throw new KernelError(
          "E_BUDGET_EXCEEDED",
          `tool action payload ${size} exceeds ${maxActionBytes} bytes`,
        );
      }

      // Baseline "allow": the host has no standing deny for this action, so the
      // gate is free to escalate it. Mirrors OpenCode's evaluator, which seeds
      // the effect from configuration and lets hooks mutate it.
      const event: OpenCodePermissionEvaluation = {
        sessionID: runId,
        action: action.kind === "shell" ? "bash" : action.kind,
        resources,
        metadata,
        effect: "allow",
        message: undefined,
      };

      for (const handler of handlers) {
        if (call.signal.aborted) {
          throw new KernelError("E_CANCELLED", "OpenCode adapter evaluation cancelled");
        }
        try {
          await Promise.resolve(handler(event));
        } catch (error) {
          if (error instanceof KernelError) throw error;
          throw new KernelError("E_PROTOCOL", "OpenCode permission.evaluate handler threw", {
            cause: error,
          });
        }
      }

      // Reading `effect` back is the enforcement point: a native deny must have
      // come from the plugin mutating the event, never from the adapter itself.
      if (event.effect === "deny") {
        return {
          kind: "deny",
          reason: event.message ?? "blocked by pinned OpenCode plugin",
          code: "opencode_veto",
        } satisfies PolicyDecision;
      }
      if (event.effect === "ask") {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          "OpenCode permission.evaluate returned an interactive ask; the bounded adapter cannot represent escalation and fails closed",
        );
      }
      return { kind: "allow" } satisfies PolicyDecision;
    },

    async afterTool(
      _action: ToolActionRequest,
      outcome: ToolActionOutcome,
    ): Promise<void> {
      observations.push(outcome);
    },

    registeredHooks(): string[] {
      return handlers.length > 0 ? [...SUPPORTED_SURFACE] : [];
    },

    observedOutcomes(): ToolActionOutcome[] {
      return [...observations];
    },

    async shutdown(): Promise<void> {
      initialized = false;
      handlers.length = 0;
      observations.length = 0;
    },
  };
}

function toResources(action: ToolActionRequest): string[] {
  const payload = action.payload;
  if (action.kind === "shell") {
    const command = payload["command"];
    return typeof command === "string" ? [command] : [];
  }
  const path = payload["path"] ?? payload["file"];
  if (typeof path === "string") return [path];
  return Object.keys(payload).sort().map((key) => `${key}=${JSON.stringify(payload[key])}`);
}

export interface OpenCodeAdapterOptions {
  /** Defaults to the pinned fixture source. */
  activate?: (ctx: OpenCodePluginCtx) => void | Promise<void>;
  /** Required when replacing the default fixture; records the exact source revision. */
  pinnedRevision?: string;
  /** Required with a replacement source; lowercase SHA-256 in `sha256:<hex>` form. */
  artifactDigest?: string;
  maxActionBytes?: number;
  onLog?: (message: string) => void;
}

export interface OpenCodeAdapter extends KernelModule {
  afterTool(action: ToolActionRequest, outcome: ToolActionOutcome): Promise<void>;
  registeredHooks(): string[];
  observedOutcomes(): ToolActionOutcome[];
}

export const OPENCODE_ADAPTER_MANIFEST: ExtensionManifest = {
  manifestVersion: "0.1",
  id: "org.self.opencode-bounded-adapter",
  version: "0.1.0",
  description: "Bounded adapter for one pinned OpenCode plugin (permission.evaluate veto only)",
  classification: "authorization",
  priority: 20,
  contract: {
    api: "self.kernel",
    range: ">=0.1.0 <0.2.0",
    profile: "milestone-policy.v1",
  },
  runtime: {
    kind: "foreign-adapter",
    host: "opencode",
    pinnedRevision: PINNED_REVISION,
    adapter: "opencode-bounded.v1",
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
    host: "opencode",
    pinnedRevision: PINNED_REVISION,
    supportedSurface: [...SUPPORTED_SURFACE],
    unsupportedSurface: [...UNSUPPORTED_SURFACE],
  },
  provenance: {
    license: "Apache-2.0",
    sourceRevision: PINNED_REVISION,
    artifactDigest: "sha256:d7cf0e18656585402442d9ab776f6a2bcc765da9b8d54379536b3045c3090add",
  },
};

/**
 * Adapt a real OpenCode plugin (the shape `Plugin.define` returns) that uses
 * only the `permission.evaluate` veto. The plugin object's `setup` is driven
 * against the bounded context so unsupported surface is rejected, not downgraded.
 */
export function createOpenCodePluginAdapter(
  plugin: OpenCodePlugin,
  provenance: { pinnedRevision: string; artifactDigest: string; license: string },
): OpenCodeAdapter {
  const base = createOpenCodeAdapter({
    pinnedRevision: provenance.pinnedRevision,
    artifactDigest: provenance.artifactDigest,
    activate: (ctx) => plugin.setup(ctx),
  });
  return {
    ...base,
    manifest: {
      ...base.manifest,
      provenance: { ...base.manifest.provenance, license: provenance.license },
    },
  };
}
