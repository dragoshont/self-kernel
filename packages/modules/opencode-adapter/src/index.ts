import {
  type ExtensionManifest,
  type PolicyDecision,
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
 * The declared, bounded tool mapping. Kernel action kinds outside this table
 * are not translated for the pinned OpenCode surface and fail closed.
 */
const DECLARED_TOOL_ACTIONS: Readonly<Record<string, string>> = {
  shell: "bash",
  write: "write",
  read: "read",
};

/** Effect values the pinned OpenCode permission surface exposes on an event. */
const VALID_EFFECTS: ReadonlySet<string> = new Set(["allow", "ask", "deny"]);

interface Activation {
  registering: boolean;
  handler?: OpenCodeEvaluateHandler;
  unsupported?: string;
}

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
 *
 * Fail-closed boundaries (enforced at runtime, asserted by C09-24):
 * - Request subjects: only `kind: "tool"` is gated. `kind: "milestone"` is the
 *   single explicitly disclosed pass-through subject — the bounded surface has
 *   no milestone hook, so a milestone proposal is not this adapter's to gate.
 *   Any other or malformed subject kind is an E_INVALID_RESULT/E_PROTOCOL
 *   error (a deny under this manifest), never a default allow.
 * - Tool mapping: only the declared kinds above are translated. A `shell`
 *   action requires a non-empty string `payload.command`; `write`/`read`
 *   require a string `payload.path`/`payload.file`. Undeclared kinds or
 *   malformed inputs error before the handler loop.
 * - Hook results: after the handler runs, `effect` must still be one of
 *   `allow | ask | deny`, and a deny `message` becomes the kernel reason only
 *   if it is a non-empty string.
 * - Hook multiplicity and timing: the pinned transcription and the recorded
 *   native probe only establish a single `permission.evaluate` handler, so no
 *   native multi-hook ordering is claimed. The bounded adapter enforces at
 *   most one `evaluate` registration per adapter (disclosed here and by the
 *   activation error), and freezes hook registration after activation; any
 *   late or re-entrant registration attempt is rejected.
 * - Cancellation: the call signal is checked before and after every await.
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
  const maxActionBytes = options.maxActionBytes ?? 64 * 1024;
  const pinnedRevision = options.pinnedRevision ?? PINNED_REVISION;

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
  let activation: Activation | undefined;
  const cancelled = (): KernelError =>
    new KernelError("E_CANCELLED", "OpenCode adapter evaluation cancelled");

  return {
    manifest,

    async init(_context: ModuleInitContext): Promise<void> {
      if (activation) {
        throw new KernelError("E_PROTOCOL", "OpenCode adapter is already initialized");
      }
      const scope: Activation = { registering: true };
      activation = scope;
      const rejectSurface = (name: string): never => {
        scope.unsupported ??= name;
        throw unsupportedSurface(name);
      };
      const permission = boundedSurface({
        async hook(name: string, handler: OpenCodeEvaluateHandler) {
          if (name !== "evaluate") return rejectSurface(`permission.${name}`);
          if (!scope.registering || activation !== scope) return rejectSurface("late permission.evaluate registration");
          if (scope.handler) return rejectSurface("multiple permission.evaluate registrations");
          if (typeof handler !== "function") return rejectSurface("invalid permission.evaluate handler");
          scope.handler = handler;
        },
      }, (key) => rejectSurface(`permission.${key}`));
      const context = boundedSurface({ permission }, rejectSurface);
      try {
        if (options.activate) await options.activate(context);
        else await activatePinned.setup(context);
        if (activation !== scope) throw new KernelError("E_NOT_ACTIVE", "OpenCode adapter stopped during setup");
        if (scope.unsupported) throw unsupportedSurface(scope.unsupported);
        if (!scope.handler) throw new KernelError("E_UNSUPPORTED_SEMANTICS", "OpenCode plugin registered no permission.evaluate hook");
      } catch (error) {
        if (activation === scope) activation = undefined;
        throw error;
      } finally {
        scope.registering = false;
      }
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
      const scope = activation;
      if (!scope?.handler || scope.registering) {
        throw new KernelError("E_NOT_ACTIVE", "OpenCode adapter is not initialized");
      }
      if (call.signal.aborted) throw cancelled();
      if (scope.unsupported) throw unsupportedSurface(scope.unsupported);

      const request = payload as Record<string, unknown> | null;
      if (!request || typeof request !== "object" || Array.isArray(request) || typeof request.kind !== "string") {
        throw new KernelError("E_PROTOCOL", "OpenCode adapter received a malformed policy request");
      }
      if (request.kind === "milestone") {
        // Disclosed pass-through, not a default allow: the bounded surface
        // gates tool actions only, so a milestone proposal is not this
        // adapter's subject to decide. Unknown kinds never reach this line.
        if (!isMilestoneSubject(request)) {
          throw new KernelError("E_INVALID_RESULT", "malformed milestone policy request");
        }
        return {
          kind: "allow",
          reason: "bounded OpenCode adapter does not gate milestone proposals",
        } satisfies PolicyDecision;
      }
      if (request.kind !== "tool") {
        throw new KernelError(
          "E_INVALID_RESULT",
          `OpenCode adapter does not gate "${request.kind}" subjects and does not decide by default`,
        );
      }

      const action = request.action as ToolActionRequest | undefined;
      if (
        !action ||
        typeof action !== "object" ||
        typeof action.actionId !== "string" ||
        action.actionId.length === 0 ||
        typeof action.kind !== "string" ||
        !action.payload ||
        typeof action.payload !== "object" ||
        Array.isArray(action.payload) ||
        typeof request.runId !== "string" ||
        request.runId.length === 0
      ) {
        throw new KernelError("E_INVALID_RESULT", "malformed tool action");
      }
      if (!Object.hasOwn(DECLARED_TOOL_ACTIONS, action.kind)) {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          `tool action kind "${action.kind}" is outside the adapter's declared mapping (${Object.keys(DECLARED_TOOL_ACTIONS).join(", ")})`,
        );
      }
      const hostAction = DECLARED_TOOL_ACTIONS[action.kind]!;

      const resources = toResources(action);
      const metadata = { kind: action.kind };
      // Budget the whole action, not just the projected resources: a write
      // payload's contents never appear in `resources`, so sizing only the
      // projection would let an oversized content body through.
      const size = Buffer.byteLength(JSON.stringify(action), "utf8");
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
        sessionID: request.runId,
        action: hostAction,
        resources,
        metadata,
        effect: "allow",
        message: undefined,
      };

      try {
        await scope.handler(event);
      } catch (error) {
        if (error instanceof KernelError) throw error;
        throw new KernelError("E_PROTOCOL", "OpenCode permission.evaluate handler threw", { cause: error });
      }
      if (call.signal.aborted) throw cancelled();
      if (activation !== scope) throw new KernelError("E_NOT_ACTIVE", "OpenCode adapter stopped during evaluation");
      if (scope.unsupported) throw unsupportedSurface(scope.unsupported);

      // Reading `effect` back is the enforcement point: a native deny must have
      // come from the plugin mutating the event, never from the adapter itself.
      // Anything outside the pinned effect set is a protocol error, not an allow.
      if (typeof event.effect !== "string" || !VALID_EFFECTS.has(event.effect)) {
        throw new KernelError(
          "E_PROTOCOL",
          "OpenCode permission.evaluate left an invalid effect; expected allow, ask or deny",
        );
      }
      if (event.effect === "deny") {
        const message =
          typeof event.message === "string" && event.message.length > 0
            ? event.message
            : "blocked by pinned OpenCode plugin";
        return {
          kind: "deny",
          reason: message,
          code: "opencode_veto",
        } satisfies PolicyDecision;
      }
      if (event.effect === "ask") {
        throw new KernelError(
          "E_UNSUPPORTED_SEMANTICS",
          "OpenCode permission.evaluate returned an interactive ask; the bounded adapter cannot represent escalation and fails closed",
        );
      }
      if (event.message !== undefined && typeof event.message !== "string") {
        throw new KernelError("E_PROTOCOL", "OpenCode permission.evaluate left an invalid allow message");
      }
      return { kind: "allow" } satisfies PolicyDecision;
    },

    registeredHooks(): string[] {
      return activation?.handler && !activation.registering ? [...SUPPORTED_SURFACE] : [];
    },

    async shutdown(): Promise<void> {
      activation = undefined;
    },
  };
}

function boundedSurface<T extends object>(surface: T, reject: (key: string) => never): T {
  return new Proxy(Object.freeze(surface), {
    get(target, key, receiver) {
      if (!Object.hasOwn(target, key)) return reject(String(key));
      return Reflect.get(target, key, receiver);
    },
  });
}

function unsupportedSurface(unsupported: string): KernelError {
  return new KernelError("E_UNSUPPORTED_SEMANTICS", `unsupported OpenCode adapter surface: ${unsupported}`);
}

/**
 * A milestone pass-through still has to be the subject it claims to be: the
 * snapshot must belong to the same run and milestone and carry a real digest.
 * Otherwise a malformed proposal would be handed an "allow" it never earned.
 */
function isMilestoneSubject(request: Record<string, unknown>): boolean {
  const snapshot = request.snapshot as Record<string, unknown> | null;
  return (
    typeof request.runId === "string" && request.runId.length > 0 &&
    typeof request.milestoneId === "string" && request.milestoneId.length > 0 &&
    typeof request.attempt === "number" && Number.isInteger(request.attempt) && request.attempt >= 1 &&
    !!snapshot && typeof snapshot === "object" && !Array.isArray(snapshot) &&
    typeof snapshot.digest === "string" && /^[0-9a-f]{64}$/u.test(snapshot.digest) &&
    snapshot.runId === request.runId &&
    snapshot.milestoneId === request.milestoneId &&
    Array.isArray(snapshot.files) &&
    typeof snapshot.createdAt === "string" && Number.isFinite(Date.parse(snapshot.createdAt))
  );
}

function toResources(action: ToolActionRequest): string[] {
  const payload = action.payload;
  if (action.kind === "shell") {
    const command = payload["command"];
    if (typeof command !== "string" || command.length === 0) {
      throw new KernelError(
        "E_INVALID_RESULT",
        "malformed shell action: payload.command must be a non-empty string",
      );
    }
    return [command];
  }
  const path = payload["path"] ?? payload["file"];
  if (typeof path !== "string" || path.length === 0 ||
      (payload.path !== undefined && payload.file !== undefined && payload.path !== payload.file)) {
    throw new KernelError(
      "E_INVALID_RESULT",
      `malformed ${action.kind} action: payload.path must be a non-empty string`,
    );
  }
  return [path];
}

export interface OpenCodeAdapterOptions {
  /** Defaults to the pinned fixture source. */
  activate?: (ctx: OpenCodePluginCtx) => void | Promise<void>;
  /** Required when replacing the default fixture; records the exact source revision. */
  pinnedRevision?: string;
  /** Required with a replacement source; lowercase SHA-256 in `sha256:<hex>` form. */
  artifactDigest?: string;
  maxActionBytes?: number;
}

export interface OpenCodeAdapter extends KernelModule {
  registeredHooks(): string[];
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
  limits: { maxActionBytes?: number } = {},
): OpenCodeAdapter {
  const base = createOpenCodeAdapter({
    pinnedRevision: provenance.pinnedRevision,
    artifactDigest: provenance.artifactDigest,
    activate: (ctx) => plugin.setup(ctx),
    ...(limits.maxActionBytes === undefined ? {} : { maxActionBytes: limits.maxActionBytes }),
  });
  return {
    ...base,
    manifest: {
      ...base.manifest,
      provenance: { ...base.manifest.provenance, license: provenance.license },
    },
  };
}
