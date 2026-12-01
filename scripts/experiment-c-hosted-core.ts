/** Separate, opt-in C follow-up. No host model call is made by importing this file. */
import {
  canonicalDigest, createRoutingPolicy, loadRoutingManifest, routeIdOf,
  type RoutedModel,
} from "./experiment-c-router.js";
import { DENY_ALL_PERMISSION_RULE, FIXED_CLI_VERSION, ROUTER_COMPARISON_TASK } from "./experiment-c-live.js";

export const HOSTED_VARIANT = "max";
export const HOSTED_MANIFEST = loadRoutingManifest({
  schemaVersion: "self-kernel.experiment-c.manifest/1",
  experiment: "C",
  policyRevision: "c-hosted-follow-up-v1",
  routingMode: "explicit-pre-request",
  fallback: "none",
  lanes: [
    { taskClass: "hosted-mai", providerID: "github-copilot", modelID: "mai-code-2" },
    { taskClass: "hosted-terra", providerID: "github-copilot", modelID: "gpt-6.1-terra" },
  ],
  limitations: ["Two model destinations on the same provider; not cross-provider routing."],
});

export interface CommandResult {
  code: number | null;
  timedOut: boolean;
  stdout: string;
}
export interface HostedHost {
  command(args: string[], timeoutMs: number): Promise<CommandResult>;
  makeWorkspace(): Promise<string>;
  removeWorkspace(path: string): Promise<void>;
}
export interface HostedOptions {
  laneTimeoutMs: number;
  cleanupTimeoutMs: number;
  /** Durable append-only writer. Throwing stops the run. Contains session IDs. */
  record(event: Record<string, unknown>): Promise<void>;
}
type Arm = "fixed" | "task-class";
type Outcome = "pass" | "fail" | "timeout" | "unavailable";
export interface ArmResult {
  arm: Arm;
  route: RoutedModel;
  outcome: Outcome;
  reason: string | null;
  prompted: boolean;
  sessionRemove: "confirmed" | "unconfirmed" | "not-created";
  sessionReadbackExact: boolean;
  assistantModels: Array<{ providerID: string | null; modelID: string | null; variant: string | null }>;
  allAssistantModelsExact: boolean;
  terminalIdle: string | null;
  taskVerified: boolean;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}
function data(value: unknown): unknown { return record(value)?.data ?? value; }
function parse(value: string): unknown { try { return JSON.parse(value); } catch { return null; } }
function apiArgs(operation: string, body?: unknown, sessionID?: string): string[] {
  return ["api", operation, ...(sessionID ? ["--param", `sessionID=${sessionID}`] : []),
    ...(body === undefined ? [] : ["--data", JSON.stringify(body)])];
}
function exactModel(value: unknown, route: RoutedModel): boolean {
  const m = record(value);
  return m?.providerID === route.providerID && m.id === route.modelID && m.variant === HOSTED_VARIANT;
}
export function exactSessionReadback(value: unknown, route: RoutedModel): boolean {
  const info = record(data(value));
  const permissions = info?.permissions;
  if (!exactModel(info?.model, route) || !Array.isArray(permissions) || permissions.length !== 1) return false;
  const rule = record(permissions[0]);
  return rule !== null && Object.keys(rule).sort().join(",") === "action,effect,resource" &&
    rule.action === DENY_ALL_PERMISSION_RULE.action && rule.effect === DENY_ALL_PERMISSION_RULE.effect &&
    rule.resource === DENY_ALL_PERMISSION_RULE.resource;
}

/** Host inventory must independently advertise one enabled exact model and max variant. */
export function inspectInventory(value: unknown, route: RoutedModel): string | null {
  const items = data(value);
  if (!Array.isArray(items)) return "inventory-unreadable";
  const matches = items.map(record).filter((m) => m?.providerID === route.providerID && m.modelID === route.modelID);
  if (matches.length !== 1) return matches.length === 0 ? "route-unavailable" : "route-ambiguous";
  const entry = matches[0]!;
  if (entry.enabled !== true) return "route-disabled";
  if (!Array.isArray(entry.variants) || !entry.variants.some((v) => record(v)?.id === HOSTED_VARIANT)) return "variant-unavailable";
  return null;
}

/** All host assistant records must be exact; an input echo is never a substitute. */
export function inspectContext(value: unknown, route: RoutedModel): {
  idle: string | null; models: ArmResult["assistantModels"]; allModelsExact: boolean; reason: string | null; taskVerified: boolean;
} {
  const entries = data(value);
  const result = { idle: null as string | null, models: [] as ArmResult["assistantModels"], allModelsExact: false, reason: null as string | null, taskVerified: false };
  if (!Array.isArray(entries)) return { ...result, reason: "context-unreadable" };
  const last = record(entries.at(-1));
  if (last?.type === "idle") result.idle = typeof last.outcome === "string" ? last.outcome : "unknown";
  const assistants = entries.map(record).filter((entry) => entry?.type === "assistant");
  result.models = assistants.map((entry) => {
    const model = record(entry?.model);
    return { providerID: typeof model?.providerID === "string" ? model.providerID : null,
      modelID: typeof model?.id === "string" ? model.id : null,
      variant: typeof model?.variant === "string" ? model.variant : null };
  });
  result.allModelsExact = assistants.length > 0 && assistants.every((entry) => exactModel(entry?.model, route));
  if (result.idle === null) return result;
  if (result.idle !== "succeeded") return { ...result, reason: `host-outcome-${result.idle}` };
  if (!result.allModelsExact) {
    return { ...result, reason: "assistant-model-mismatch-or-absent" };
  }
  const final = assistants.at(-1)!;
  if (final?.finish !== "stop") return { ...result, reason: "assistant-not-completed" };
  if (entries.some((entry) => record(entry)?.type === "tool")) return { ...result, reason: "unexpected-tool-record" };
  const text = Array.isArray(final.content) ? final.content.map((part) => {
    const p = record(part); return p?.type === "text" && typeof p.text === "string" ? p.text : "";
  }).join("") : "";
  try { result.taskVerified = JSON.stringify(JSON.parse(text)) === ROUTER_COMPARISON_TASK.expected; } catch { /* fail closed */ }
  if (!result.taskVerified) result.reason = "task-result-mismatch";
  return result;
}

export async function runHosted(host: HostedHost, options: HostedOptions): Promise<ArmResult[]> {
  if (!Number.isInteger(options.laneTimeoutMs) || options.laneTimeoutMs < 5_000 || options.laneTimeoutMs > 180_000 ||
      !Number.isInteger(options.cleanupTimeoutMs) || options.cleanupTimeoutMs < 1_000 || options.cleanupTimeoutMs > 30_000) {
    throw new Error("invalid finite timeout bounds");
  }
  const taskClass = "hosted-terra";
  const routes = [
    { arm: "fixed" as const, route: createRoutingPolicy(HOSTED_MANIFEST, { kind: "fixed", targetTaskClass: "hosted-mai" }).select(taskClass) },
    { arm: "task-class" as const, route: createRoutingPolicy(HOSTED_MANIFEST, { kind: "task-class" }).select(taskClass) },
  ];
  await options.record({ event: "start", manifestDigest: canonicalDigest(HOSTED_MANIFEST),
    taskId: ROUTER_COMPARISON_TASK.id, taskDigest: canonicalDigest(ROUTER_COMPARISON_TASK),
    routes, variant: HOSTED_VARIANT, maximumPrompts: 2, laneTimeoutMs: options.laneTimeoutMs,
    cleanupTimeoutMs: options.cleanupTimeoutMs, noProviderTokenOrDollarCeiling: true,
    disclosure: "Same provider; pre-request selection inside an existing host, not cross-provider or native model-switching evidence. Gate checks are separate and are not run here. Two prompt submissions do not imply a limit of two provider calls: host retries or agent steps may occur. Session removal confirmation is not proof of provider-side cancellation or a token/dollar ceiling." });
  const results: ArmResult[] = [];
  let preflightReason: string | null = null;
  let inventory: unknown = null;
  try {
    const version = await host.command(["--version"], 15_000);
    if (version.timedOut || version.code !== 0 || !new RegExp(`^opencode v${FIXED_CLI_VERSION.replaceAll(".", "\\.")}\\s*$`).test(version.stdout)) {
      preflightReason = "cli-version-unavailable-or-mismatch";
    } else {
      const listing = await host.command(apiArgs("model.list"), 30_000);
      if (listing.timedOut || listing.code !== 0) preflightReason = "inventory-unavailable";
      else inventory = parse(listing.stdout);
    }
  } catch { preflightReason = "preflight-error"; }
  await options.record({ event: "preflight", reason: preflightReason, cliVersionPin: FIXED_CLI_VERSION });
  let stopReason: string | null = null;
  for (const { arm, route } of routes) {
    const result: ArmResult = { arm, route, outcome: "unavailable", reason: null, prompted: false,
      sessionRemove: "not-created", sessionReadbackExact: false, assistantModels: [], allAssistantModelsExact: false, terminalIdle: null, taskVerified: false };
    if (stopReason || preflightReason || inspectInventory(inventory, route)) {
      result.reason = stopReason ?? preflightReason ?? inspectInventory(inventory, route);
      results.push(result);
      await options.record({ event: "arm-result", ...result });
      continue;
    }
    let workspace: string | null = null;
    let sessionID: string | null = null;
    let createAttempted = false;
    const deadline = Date.now() + options.laneTimeoutMs;
    const call = async (operation: string, body?: unknown, id?: string): Promise<CommandResult> => {
      const remaining = deadline - Date.now();
      if (remaining <= 0) return { code: null, timedOut: true, stdout: "" };
      return host.command(apiArgs(operation, body, id), Math.min(30_000, remaining));
    };
    try {
      workspace = await host.makeWorkspace();
      await options.record({ event: "arm-start", arm, route, workspace });
      createAttempted = true;
      const created = await call("session.create", { title: `self-kernel-c-hosted:${arm}`, agent: "plan",
        location: { directory: workspace }, model: { providerID: route.providerID, id: route.modelID, variant: HOSTED_VARIANT },
        permissions: [DENY_ALL_PERMISSION_RULE] });
      const info = record(data(parse(created.stdout)));
      sessionID = typeof info?.id === "string" && info.id.length > 0 ? info.id : null;
      if (created.timedOut || created.code !== 0 || !sessionID) {
        result.outcome = created.timedOut ? "timeout" : "fail";
        result.reason = "session-create-unconfirmed";
      } else {
        // Persist the recovery handle before any prompt. The report is private (0600).
        await options.record({ event: "session-created", arm, sessionID });
        const readback = await call("session.get", undefined, sessionID);
        result.sessionReadbackExact = readback.code === 0 && !readback.timedOut && exactSessionReadback(parse(readback.stdout), route);
        if (!result.sessionReadbackExact) {
          result.outcome = readback.timedOut ? "timeout" : "fail";
          result.reason = "session-model-or-permissions-readback-mismatch";
        } else {
          await options.record({ event: "prompt-attempt", arm, route: routeIdOf(route), variant: HOSTED_VARIANT });
          const prompt = await call("session.prompt", { text: ROUTER_COMPARISON_TASK.prompt }, sessionID);
          result.prompted = true; // attempted, including transport uncertainty
          if (prompt.timedOut || prompt.code !== 0) {
            result.outcome = prompt.timedOut ? "timeout" : "fail";
            result.reason = prompt.timedOut ? "session-prompt-timeout" : `session-prompt-exit-${prompt.code}`;
          } else {
            const wait = await call("experimental.session.wait", undefined, sessionID);
            if (wait.timedOut || wait.code !== 0) {
              result.outcome = wait.timedOut ? "timeout" : "fail";
              result.reason = wait.timedOut ? "session-wait-timeout" : `session-wait-exit-${wait.code}`;
            } else {
              const context = await call("session.context", undefined, sessionID);
              const observed = inspectContext(parse(context.stdout), route);
              result.assistantModels = observed.models;
              result.allAssistantModelsExact = observed.allModelsExact;
              result.terminalIdle = observed.idle;
              result.taskVerified = observed.taskVerified;
              result.reason = context.timedOut ? "session-context-timeout" : context.code !== 0 ? `session-context-exit-${context.code}` : observed.reason ?? (observed.idle === null ? "idle-unavailable" : null);
              result.outcome = context.timedOut ? "timeout" : result.reason ? "fail" : "pass";
            }
          }
        }
      }
    } catch {
      result.outcome = "fail";
      result.reason = "host-or-report-error";
      stopReason = "prior-host-or-report-error";
    } finally {
      if (sessionID) {
        try {
          const removed = await host.command(apiArgs("session.remove", undefined, sessionID), options.cleanupTimeoutMs);
          result.sessionRemove = !removed.timedOut && removed.code === 0 ? "confirmed" : "unconfirmed";
        } catch { result.sessionRemove = "unconfirmed"; }
      } else if (createAttempted) {
        // The server might have created a session whose id was not returned.
        result.sessionRemove = "unconfirmed";
      }
      if (result.sessionRemove === "unconfirmed") {
        stopReason = "prior-session-removal-unconfirmed";
        result.outcome = "fail";
        result.reason = result.reason ? `${result.reason};session-remove-unconfirmed` : "session-remove-unconfirmed";
      } else if (workspace) {
        try { await host.removeWorkspace(workspace); } catch { result.outcome = "fail"; result.reason = "workspace-cleanup-failed"; }
      }
    }
    results.push(result);
    await options.record({ event: "arm-result", ...result });
  }
  await options.record({ event: "finished", ok: results.length === 2 && results.every((r) => r.outcome === "pass"),
    promptsAttempted: results.filter((r) => r.prompted).length });
  return results;
}
