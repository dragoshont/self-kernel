/**
 * Independent minimal direct-call composition comparator for the same named
 * C0/C1/C2 subset. This is NOT a wrapper around `Kernel`: it shares no code with
 * `@self/kernel` and only uses Node builtins, the harness digest, and its own
 * types. It genuinely mediates a function/tool marker effect (a marker file)
 * behind caller-supplied principal/operation, allow/deny/defer, an action-ID
 * approval allowlist, cancellation, and an in-process replay guard. inputDigest
 * is only checked for presence; approval does NOT bind its value, an attempt,
 * principal, expiry or revocation. It has NO durable store. Snapshot-bound C2
 * authority and C3 crash/restart equivalence are NOT established.
 *
 * The compatibility notes are deliberately conservative: this is a scoped
 * comparator for equivalent component scope, not a claim of kernel parity.
 */

import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { sha256 } from "./lib/harness.ts";

export type Decision =
  | { kind: "allow" }
  | { kind: "deny"; reason: string }
  | { kind: "defer"; reason: string };

export interface Principal {
  identity: string;
  roles: string[];
}

export interface GovernedAction {
  principal: Principal;
  op: string;
  actionId: string;
  inputDigest?: string;
  signal?: AbortSignal;
}

export interface Outcome {
  actionId: string;
  status: "succeeded" | "denied" | "cancelled" | "deferred" | "alreadyApplied";
  detail?: string;
}

export interface Operation {
  policy: (action: GovernedAction) => Decision;
  execute: (action: GovernedAction) => void;
  /** Operation requires an explicit current approval for this actionId. */
  requiresApproval?: boolean;
}

export interface ObservationSink {
  events: Array<{ type: string; actionId: string }>;
  emit: (type: string, actionId: string) => void;
}

export interface GovernorOptions {
  markerRoot: string;
  operations: Map<string, Operation>;
  approvals?: Set<string>;
  observation?: ObservationSink;
  /** Fail closed (deny) when an authority policy provider throws. Default true. */
  failClosedOnPolicyError?: boolean;
  /** Test seam awaited between policy and effect (for cancellation timing). */
  beforeEffect?: () => Promise<void>;
}

export interface GovernorStats {
  policyEvals: number;
  executions: number;
}

export interface Governor {
  execute: (action: GovernedAction) => Promise<Outcome>;
  stats: GovernorStats;
}

export function makeObservationSink(): ObservationSink {
  const events: ObservationSink["events"] = [];
  return {
    events,
    emit: (type, actionId) => {
      events.push({ type, actionId });
    },
  };
}

/**
 * The governing transition. Order mirrors the required controls: principal,
 * cancellation, operation lookup, immutable input, replay, policy, current
 * approval, a last pre-effect cancellation check, then the mediated effect.
 */
export function makeGovernor(options: GovernorOptions): Governor {
  const applied = new Map<string, Outcome>(); // in-process only: no C3 durability
  const approvals = options.approvals ?? new Set<string>();
  const stats: GovernorStats = { policyEvals: 0, executions: 0 };

  const writeMarker = (action: GovernedAction): void => {
    writeFileSync(
      join(options.markerRoot, `${action.actionId}.marker`),
      `cmp-marker:${action.actionId}:principal=${action.principal.identity}`,
      "utf8",
    );
  };

  return {
    stats,
    async execute(action: GovernedAction): Promise<Outcome> {
      // C0 explicit principal (caller-supplied, not authenticated — see notes).
      if (!action.principal || typeof action.principal.identity !== "string" ||
          action.principal.identity.length === 0) {
        options.observation?.emit("cmp.denied", action.actionId);
        return { actionId: action.actionId, status: "denied", detail: "missing principal" };
      }
      // C2 cancellation before any authority work.
      if (action.signal?.aborted) {
        options.observation?.emit("cmp.cancelled", action.actionId);
        return { actionId: action.actionId, status: "cancelled", detail: "aborted before authorization" };
      }
      // Registry-mediated operation dispatch.
      const op = options.operations.get(action.op);
      if (!op) {
        options.observation?.emit("cmp.denied", action.actionId);
        return { actionId: action.actionId, status: "denied", detail: `unknown operation ${action.op}` };
      }
      // Immutable input digest required.
      if (typeof action.inputDigest !== "string" || action.inputDigest.length === 0) {
        options.observation?.emit("cmp.denied", action.actionId);
        return { actionId: action.actionId, status: "denied", detail: "missing immutable input digest" };
      }
      // C2 in-process replay guard (within this governor only).
      const prior = applied.get(action.actionId);
      if (prior) {
        return { ...prior, status: "alreadyApplied", detail: prior.detail };
      }

      stats.policyEvals += 1;
      let decision: Decision;
      try {
        decision = op.policy(action);
      } catch (error) {
        // Fail-closed substitutes for an unavailable/throwing authority provider.
        if (options.failClosedOnPolicyError ?? true) {
          options.observation?.emit("cmp.denied", action.actionId);
          return {
            actionId: action.actionId,
            status: "denied",
            detail: `policy_unavailable: ${error instanceof Error ? error.message : String(error)}`,
          };
        }
        decision = { kind: "allow" };
      }
      if (decision.kind === "deny") {
        options.observation?.emit("cmp.denied", action.actionId);
        return { actionId: action.actionId, status: "denied", detail: decision.reason };
      }
      if (decision.kind === "defer") {
        // Memory comparator models defer as pending, not executed.
        options.observation?.emit("cmp.deferred", action.actionId);
        return { actionId: action.actionId, status: "deferred", detail: decision.reason };
      }

      // C1 current approval.
      if (op.requiresApproval && !approvals.has(action.actionId)) {
        options.observation?.emit("cmp.denied", action.actionId);
        return { actionId: action.actionId, status: "denied", detail: "no current approval" };
      }

      if (options.beforeEffect) await options.beforeEffect();

      // Last gate before the effect.
      if (action.signal?.aborted) {
        options.observation?.emit("cmp.cancelled", action.actionId);
        return { actionId: action.actionId, status: "cancelled", detail: "cancelled after authorization, before effect" };
      }

      // Mediated effect: run the operation, then write the shared marker that the
      // runner observes independently on disk.
      stats.executions += 1;
      op.execute(action);
      writeMarker(action);
      const outcome: Outcome = {
        actionId: action.actionId,
        status: "succeeded",
        detail: `executed ${action.op}`,
      };
      applied.set(action.actionId, outcome);
      options.observation?.emit("cmp.effect", action.actionId);
      return outcome;
    },
  };
}

/** Always write the mediated marker so the effect is observable on disk. */
export function digestInput(input: Record<string, unknown>): string {
  return sha256(JSON.stringify(input));
}
