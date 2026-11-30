import type { ToolPolicyRequest } from "@self/contracts";
import { KernelError, parsePolicyDecision, type ChildProcessTransport } from "@self/kernel";

export interface NativePermissionEvaluation {
  readonly sessionID: string;
  readonly action: string;
  readonly resources: readonly string[];
  readonly source?: { readonly type: "tool"; readonly id: string };
  effect: "allow" | "ask" | "deny";
  message?: string;
}

export interface BridgeDecision {
  actionId: string;
  result: "allow" | "deny" | "timeout" | "unavailable" | "invalid";
}

/**
 * Bounded OpenCode hook for a named permission action. The resource is a
 * single command-shaped policy input; this hook never executes it. The caller
 * supplies a trusted worker identity and the kernel run associated with the
 * OpenCode location. Native asks remain subject to OpenCode's approval flow.
 */
export function createNativePermissionBridge(options: {
  transport: Pick<ChildProcessTransport, "request">;
  action: string;
  runId: string;
  worker: ToolPolicyRequest["worker"];
  timeoutMs: number;
  onDecision?: (decision: BridgeDecision) => void;
}): (event: NativePermissionEvaluation) => Promise<void> {
  return async (event) => {
    if (event.action !== options.action || event.effect === "deny") return;

    const originalEffect = event.effect;
    const originalMessage = event.message;
    event.effect = "deny";
    event.message = "Kernel authorization unavailable";

    if (originalEffect !== "allow" && originalEffect !== "ask") return;
    const actionId = event.source?.type === "tool" ? event.source.id : undefined;
    const resource = event.resources[0];
    if (!actionId || event.resources.length !== 1 || typeof resource !== "string") return;

    let result: BridgeDecision["result"] = "invalid";
    try {
      const response = await options.transport.request(
        "policy.evaluate.v1",
        {
          kind: "tool",
          runId: options.runId,
          action: { actionId, kind: "shell", payload: { command: resource } },
          worker: options.worker,
          context: { host: "opencode", sessionId: event.sessionID },
        } satisfies ToolPolicyRequest,
        { timeoutMs: options.timeoutMs, traceId: actionId },
      );
      const envelope = response as { actionId?: unknown; decision?: unknown } | null;
      const decision = envelope?.actionId === actionId ? parsePolicyDecision(envelope.decision) : null;
      if (decision?.kind === "allow") {
        result = "allow";
        event.effect = originalEffect;
        if (originalMessage === undefined) delete event.message;
        else event.message = originalMessage;
      } else if (decision?.kind === "deny") {
        result = "deny";
        event.message = decision.reason;
      }
    } catch (error) {
      result = error instanceof KernelError && error.code === "E_TIMEOUT" ? "timeout" : "unavailable";
    }

    try {
      options.onDecision?.({ actionId, result });
    } catch {
      // Observation cannot affect the permission outcome.
    }
  };
}
