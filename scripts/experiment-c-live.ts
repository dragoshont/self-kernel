/**
 * Experiment C — live-mode generation transport (opt-in; makes REAL model
 * calls on the operator's active OpenCode configuration).
 *
 * Transport: the INSTALLED `opencode` CLI v2.0.31 `api` subcommand against
 * the running background service (active configuration), using the EXACT
 * operations executed successfully against both routed providers:
 *
 *   session.create            — fixed body: {title, agent:"plan",
 *                               location:{directory:<fresh temp workspace>},
 *                               model:{providerID, id}, permissions:[deny-all]}
 *   session.get               — host read-back that VERIFIES the created
 *                               session really carries the deny-all rule; the
 *                               create response is only an echo of the request
 *                               body and is never treated as applied. No
 *                               prompt is sent unless this verification
 *                               succeeds.
 *   session.prompt            — {text:<fixed bounded probe>} with the
 *                               pre-request-chosen session model
 *   experimental.session.wait — bounded by the remaining lane deadline
 *   session.context           — host-recorded metadata; the effective model
 *                               is read HERE, from the host's own assistant
 *                               record {model:{providerID,id}}, never from
 *                               the routing input
 *
 * The provider+model pair is fixed at session.create time — before any
 * request is dispatched.
 *
 * Rules encoded here:
 * - Target CLI version is pinned (FIXED_CLI_VERSION). A mismatched host is
 *   reported as transport-unavailable and NOTHING is dispatched: an unknown
 *   API shape must not be dispatched against, and the deny-all permission
 *   shape is only trusted on the pinned version.
 * - One bounded deadline per lane (default 180s, `--lane-timeout-ms`). A
 *   verified host behaviour is that a request can finish AFTER a CLI call
 *   times out; a lane is only `pass` when session.context itself shows the
 *   completed assistant plus terminal idle/outcome "succeeded" inside the
 *   deadline — otherwise `timeout`, never pass.
 * - Pass requires: session created, the deny-all permission list VERIFIED on
 *   the host's own session record before any prompt, prompt accepted, terminal
 *   idle with outcome "succeeded", a completed assistant record (finish
 *   "stop"), host-recorded providerID+modelID, and an exact match against the
 *   routed pair. Missing or mismatched metadata is FAIL, not pass.
 * - No retries with a substitute model; an unavailable model stays observable
 *   at the failing step's exit code.
 * - Hygiene: no raw session ids, prompts, or response transcripts in the
 *   outcome — only hashes, byte counts, completed-step ids, and exit codes.
 */

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  compareEffectiveMetadata,
  routeIdOf,
  type EffectiveModelMetadata,
  type RoutedModel,
} from "./experiment-c-router.js";

export const LIVE_TRANSPORT = "opencode-api-cli-background-service" as const;

/** The exact installed CLI revision the fixed operation shapes were verified on. */
export const FIXED_CLI_VERSION = "2.0.31" as const;

/** Bounded, harmless probe text. Never routed to any tool, never recorded. */
export const LIVE_PROBE_TEXT =
  "Routing probe. Reply with exactly this token and nothing else: SELF_KERNEL_C_ROUTE_PROBE";

export const ROUTER_COMPARISON_TASK = {
  id: "typescript-array-trace-v1",
  prompt: "Compute the exact result of this TypeScript expression: JSON.stringify([1, 2, 3, 4].filter(n => n % 2 === 0).map(n => n * n)). Reply with only the resulting JSON, without prose or code fences.",
  expected: "[4,16]",
} as const;

export const LIVE_OPERATIONS = [
  "session.create",
  "session.get",
  "session.prompt",
  "experimental.session.wait",
  "session.context",
] as const;

export interface LiveCliOptions {
  bin: string;
  laneTimeoutMs: number;
  server?: string;
  nonce: string;
  /** Escape hatch for operator diagnostics only; default false (pinned). */
  allowUnpinnedCli?: boolean;
}

export interface LiveTask {
  prompt: string;
  expected?: string;
  /** Called locally after matching effective metadata. The answer is never returned in the report. */
  accept?: (answer: string) => boolean;
}

export type LiveLaneOutcomeKind =
  | "pass"
  | "fail"
  | "timeout"
  | "transport-unavailable";

export interface LiveLaneOutcome {
  readonly outcome: LiveLaneOutcomeKind;
  readonly failReason: string | null;
  readonly steps: readonly string[];
  readonly durationMs: number;
  readonly sessionHash: string | null;
  readonly effective: EffectiveModelMetadata | null;
  readonly effectiveCompare: ReturnType<typeof compareEffectiveMetadata> | null;
  readonly lastAssistantBytes: number | null;
  readonly lastAssistantSha256: string | null;
  /**
   * "verified" only after the host's own session record (session.get) shows the
   * exact deny-all rule; "not-dispatched" when nothing was verified.
   */
  readonly denyAllPermissions: "verified" | "not-dispatched";
  readonly cliVersion: string | null;
  readonly workspaceRedacted: string;
  readonly taskVerified?: boolean;
}

export interface LivePreflight {
  readonly cliVersion: string | null;
  readonly cliVersionMatchesPin: boolean;
  readonly inventory: ReadonlySet<string>;
  readonly failure: string | null;
}

interface CliResult {
  code: number | null;
  stdout: string;
  timedOut: boolean;
  stderrBytes: number;
}

const POLL_INTERVAL_MS = 5_000;
const CALL_TIMEOUT_MS = 30_000;
const OUTPUT_CAP_BYTES = 2_000_000;

async function runCli(
  bin: string,
  args: string[],
  timeoutMs: number,
): Promise<CliResult> {
  return await new Promise<CliResult>((resolve) => {
    const child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderrBytes = 0;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      if (stdout.length < OUTPUT_CAP_BYTES) stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderrBytes += chunk.length;
    });
    child.on("error", () => {
      clearTimeout(timer);
      resolve({ code: -1, stdout: "", timedOut, stderrBytes: stderrBytes + 1 });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, timedOut, stderrBytes });
    });
  });
}

function hashField(nonce: string, value: string): string {
  return "sha256:" + createHash("sha256").update(`self-kernel-c:${nonce}:${value}`).digest("hex");
}

function parseCliVersion(stdout: string): string | null {
  const match = /v(\d+\.\d+\.\d+)/.exec(stdout);
  return match?.[1] ?? null;
}

function parseJsonLoose(text: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    // tolerate surrounding noise lines: scan lines, keep last valid JSON value
    let last: unknown = null;
    for (const line of trimmed.split("\n")) {
      try {
        last = JSON.parse(line.trim());
      } catch {
        /* skip */
      }
    }
    return last;
  }
}

/**
 * The exact deny-all rule the fixed session.create body sends, in the shape the
 * installed host stores and returns it.
 */
export const DENY_ALL_PERMISSION_RULE = {
  action: "*",
  resource: "*",
  effect: "deny",
} as const;

/**
 * Does a host record of the session carry the exact deny-all rule?
 *
 * Shape verified against the installed host (CLI 2.0.31): `session.get` returns
 * `{data:{...,permissions:[{action,resource,effect}]}}`. A top-level
 * `permissions` is accepted too, defensively. Anything else — the field absent
 * from the installed schema, a different rule, unparsable output — returns
 * false, so an unverifiable host fails closed instead of defaulting to applied.
 */
export function hasDenyAllRule(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  const envelope = record["data"];
  const candidates = [
    record["permissions"],
    envelope && typeof envelope === "object" ? (envelope as Record<string, unknown>)["permissions"] : undefined,
  ];
  for (const candidate of candidates) {
    if (!Array.isArray(candidate)) continue;
    const matched = candidate.some((rule) => {
      if (!rule || typeof rule !== "object") return false;
      const entry = rule as Record<string, unknown>;
      return (
        entry["action"] === DENY_ALL_PERMISSION_RULE.action &&
        entry["resource"] === DENY_ALL_PERMISSION_RULE.resource &&
        entry["effect"] === DENY_ALL_PERMISSION_RULE.effect
      );
    });
    if (matched) return true;
  }
  return false;
}

/** Unwrap common `{data: ...}` envelopes and return an array when possible. */
function asArray(value: unknown): unknown[] | null {
  if (Array.isArray(value)) return value;
  if (value && typeof value === "object") {
    const data = (value as Record<string, unknown>)["data"];
    if (Array.isArray(data)) return data;
  }
  return null;
}

// --- Context inspection (shape verified against the installed host) ----------

interface CompletedAssistant {
  providerID: string;
  modelID: string;
  variant: string | null;
  rawBytes: number;
  rawSha256: string;
  text: string;
}

function readContext(entries: unknown[]): {
  terminalIdle: { outcome: string } | null;
  lastCompletedAssistant: CompletedAssistant | null;
} {
  let terminalIdle: { outcome: string } | null = null;
  const last = entries[entries.length - 1];
  if (last && typeof last === "object" && (last as Record<string, unknown>)["type"] === "idle") {
    const outcome = (last as Record<string, unknown>)["outcome"];
    terminalIdle = { outcome: typeof outcome === "string" ? outcome : "unknown" };
  }
  let found: CompletedAssistant | null = null;
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const record = entry as Record<string, unknown>;
    if (record["type"] !== "assistant") continue;
    if (record["finish"] !== "stop") continue;
    const model = record["model"];
    if (!model || typeof model !== "object") continue;
    const providerID = (model as Record<string, unknown>)["providerID"];
    const modelID = (model as Record<string, unknown>)["id"];
    if (typeof providerID !== "string" || typeof modelID !== "string") continue;
    const variant = (model as Record<string, unknown>)["variant"];
    const serialized = JSON.stringify(record);
    found = {
      providerID,
      modelID,
      variant: typeof variant === "string" ? variant : null,
      rawBytes: Buffer.byteLength(serialized),
      rawSha256: "sha256:" + createHash("sha256").update(serialized).digest("hex"),
      text: Array.isArray(record["content"])
        ? record["content"].map((part: unknown) => {
            if (!part || typeof part !== "object") return "";
            const value = part as Record<string, unknown>;
            return value.type === "text" && typeof value.text === "string" ? value.text : "";
          }).join("")
        : "",
    };
  }
  return { terminalIdle, lastCompletedAssistant: found };
}

// --- Public entry points -----------------------------------------------------

export async function probeLivePreflight(options: LiveCliOptions): Promise<LivePreflight> {
  const version = await runCli(options.bin, ["--version"], 15_000);
  if (version.timedOut || version.code !== 0) {
    return {
      cliVersion: null,
      cliVersionMatchesPin: false,
      inventory: new Set(),
      failure: "cli-version-probe-failed",
    };
  }
  const cliVersion = parseCliVersion(version.stdout);
  const cliVersionMatchesPin = cliVersion === FIXED_CLI_VERSION;
  if (!cliVersionMatchesPin && !options.allowUnpinnedCli) {
    // The fixed request/permission shapes below are only trusted on the pin.
    // On any other host nothing is dispatched — observable, no guessing.
    return {
      cliVersion,
      cliVersionMatchesPin,
      inventory: new Set(),
      failure: `cli-version-mismatch (target ${FIXED_CLI_VERSION})`,
    };
  }

  const models = await runCli(options.bin, ["models"], 60_000);
  const inventory = new Set<string>();
  if (!models.timedOut && models.code === 0) {
    for (const line of models.stdout.split("\n")) {
      const token = (line.trim().split(/\s+/)[0] ?? "").trim();
      if (token.includes("/") && !token.startsWith("#")) inventory.add(token);
    }
  }
  const inventoryFailure = models.timedOut
    ? "model-inventory-timeout"
    : models.code !== 0
      ? "model-inventory-unavailable"
      : null;
  return { cliVersion, cliVersionMatchesPin, inventory, failure: inventoryFailure };
}

/**
 * One live lane: create an isolated pinned-shape session whose model is the
 * pre-request-chosen pair, prompt it once with the fixed probe, wait within
 * the lane deadline, then require the host's own completed assistant record
 * and terminal idle/succeeded before judging the route.
 */
export async function runLiveLane(
  route: RoutedModel,
  options: LiveCliOptions,
  observedInventory?: ReadonlySet<string>,
  task?: LiveTask,
): Promise<LiveLaneOutcome> {
  const started = Date.now();
  const steps: string[] = [];
  const args = (extra: string[]) => [
    ...(options.server ? ["--server", options.server] : []),
    ...extra,
  ];
  const settle = (
    outcome: LiveLaneOutcomeKind,
    failReason: string | null,
    extra: Partial<LiveLaneOutcome> = {},
  ): LiveLaneOutcome => ({
    outcome,
    failReason,
    steps,
    durationMs: Date.now() - started,
    sessionHash: null,
    effective: null,
    effectiveCompare: null,
    lastAssistantBytes: null,
    lastAssistantSha256: null,
    denyAllPermissions: "not-dispatched",
    cliVersion: null,
    workspaceRedacted: "<temp>/experiment-c-lane",
    ...extra,
  });

  if (observedInventory && observedInventory.size > 0 && !observedInventory.has(routeIdOf(route))) {
    // Observable refusal BEFORE dispatch: no session is created, no call is
    // made, and nothing is retried on a substitute model.
    return settle("fail", "model-unavailable-in-observed-inventory");
  }

  const workspace = await mkdtemp(join(tmpdir(), "experiment-c-lane-"));
  try {
    // 1. Create an isolated session; the model pair is fixed here, before
    //    any request, with the agent pinned to read-only `plan` and a
    //    deny-all permission list in the exact installed shape.
    const createBody = {
      title: `self-kernel-experiment-c:${route.taskClass}`,
      agent: "plan",
      location: { directory: workspace },
      model: { providerID: route.providerID, id: route.modelID },
      permissions: [{ action: "*", resource: "*", effect: "deny" }],
    };
    const createResult = await runCli(
      options.bin,
      args(["api", "session.create", "--data", JSON.stringify(createBody)]),
      Math.min(CALL_TIMEOUT_MS, Math.max(1_000, options.laneTimeoutMs - (Date.now() - started))),
    );
    if (createResult.timedOut) return settle("timeout", "session.create-timeout");
    if (createResult.code !== 0) return settle("fail", `session.create-exit-${createResult.code}`);
    const createValue = parseJsonLoose(createResult.stdout);
    const sessionID =
      createValue && typeof createValue === "object"
        ? ((createValue as Record<string, unknown>)["id"] ??
           (createValue as Record<string, unknown>)["sessionID"] ??
           ((createValue as Record<string, unknown>)["data"] as Record<string, unknown> | undefined)?.["id"])
        : null;
    if (typeof sessionID !== "string" || !sessionID) {
      return settle("fail", "session.create-id-unreadable");
    }
    const sessionHash = hashField(options.nonce, sessionID);
    steps.push("created");

    // 1b. VERIFY the deny-all list against the host's own record of the session
    //     BEFORE anything is prompted. The create response only echoes the
    //     request body, so it proves nothing; `session.get` is the host's
    //     read-back. If the installed schema exposes no permissions field, or
    //     exposes a different rule, or the read-back cannot be completed, the
    //     lane fails closed and NO prompt is sent.
    const getResult = await runCli(
      options.bin,
      args(["api", "session.get", "--param", `sessionID=${sessionID}`]),
      Math.min(CALL_TIMEOUT_MS, Math.max(1_000, options.laneTimeoutMs - (Date.now() - started))),
    );
    if (getResult.timedOut) return settle("fail", "deny-all-not-verified", { sessionHash });
    if (getResult.code !== 0) return settle("fail", "deny-all-not-verified", { sessionHash });
    if (!hasDenyAllRule(parseJsonLoose(getResult.stdout))) {
      return settle("fail", "deny-all-not-verified", { sessionHash });
    }
    steps.push("deny-all-verified");
    const dispatched = { sessionHash, denyAllPermissions: "verified" as const };

    const deadline = started + options.laneTimeoutMs;
    const remaining = () => deadline - Date.now();

    // 2. Submit one bounded prompt; model is already fixed by the session.
    const promptResult = await runCli(
      options.bin,
      args([
        "api",
        "session.prompt",
        "--param",
        `sessionID=${sessionID}`,
        "--data",
        JSON.stringify({ text: task?.prompt ?? LIVE_PROBE_TEXT }),
      ]),
      Math.max(1_000, Math.min(CALL_TIMEOUT_MS, remaining())),
    );
    if (promptResult.timedOut) return settle("timeout", "session.prompt-timeout", dispatched);
    if (promptResult.code !== 0) {
      return settle("fail", `session.prompt-exit-${promptResult.code}`, dispatched);
    }
    steps.push("prompted");

    // 3. Wait, bounded by the remaining lane deadline, then read the host's
    //    own context. The CLI stream may die while the session still
    //    completes; only session.context settles the verdict.
    while (remaining() > POLL_INTERVAL_MS) {
      await runCli(
        options.bin,
        args(["api", "experimental.session.wait", "--param", `sessionID=${sessionID}`]),
        Math.max(1_000, remaining()),
      );
      const context = await runCli(
        options.bin,
        args(["api", "session.context", "--param", `sessionID=${sessionID}`]),
        Math.max(1_000, Math.min(CALL_TIMEOUT_MS, remaining())),
      );
      if (context.timedOut) return settle("timeout", "session.context-timeout", dispatched);
      if (context.code === 0) {
        const parsed = asArray(parseJsonLoose(context.stdout));
        if (parsed) {
          steps.push("context-read");
          if (readContext(parsed).terminalIdle) {
            return judge(parsed, route, settle, steps, dispatched, task);
          }
        }
      }
      await new Promise((r) => setTimeout(r, Math.min(POLL_INTERVAL_MS, Math.max(250, remaining()))));
    }
    return settle("timeout", "deadline-exceeded-without-idle", dispatched);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
}

function judge(
  entries: unknown[],
  route: RoutedModel,
  settle: (
    outcome: LiveLaneOutcomeKind,
    failReason: string | null,
    extra?: Partial<LiveLaneOutcome>,
  ) => LiveLaneOutcome,
  steps: string[],
  dispatched: { sessionHash: string; denyAllPermissions: "verified" },
  task?: LiveTask,
): LiveLaneOutcome {
  const { terminalIdle, lastCompletedAssistant } = readContext(entries);
  // terminalIdle presence is guaranteed by the caller; re-check for types.
  if (!terminalIdle) return settle("timeout", "deadline-exceeded-without-idle", dispatched);
  steps.push(`idle:${terminalIdle.outcome}`);
  if (terminalIdle.outcome !== "succeeded") {
    return settle("fail", `host-outcome-${terminalIdle.outcome}`, dispatched);
  }
  if (!lastCompletedAssistant) {
    // The host exposes no completed assistant model record for this session:
    // report failure, never pass.
    return settle("fail", "effective-model-metadata-unavailable", dispatched);
  }
  const effective: EffectiveModelMetadata = {
    providerID: lastCompletedAssistant.providerID,
    modelID: lastCompletedAssistant.modelID,
    source: "host-context-api",
  };
  const comparison = compareEffectiveMetadata(route, effective);
  const extra: Partial<LiveLaneOutcome> = {
    ...dispatched,
    effective,
    effectiveCompare: comparison,
    lastAssistantBytes: lastCompletedAssistant.rawBytes,
    lastAssistantSha256: lastCompletedAssistant.rawSha256,
  };
  steps.push("metadata-compared");
  if (!comparison.match) return settle("fail", `effective-metadata-${comparison.reason}`, extra);
  steps.push("matched");
  if (task?.expected !== undefined || task?.accept) {
    let taskVerified = false;
    try {
      taskVerified = task.accept?.(lastCompletedAssistant.text) ??
        JSON.stringify(JSON.parse(lastCompletedAssistant.text)) === task.expected;
    }
    catch { /* an unparseable answer is a failed task */ }
    return settle(taskVerified ? "pass" : "fail", taskVerified ? null : "task-result-mismatch", { ...extra, taskVerified });
  }
  return settle("pass", null, extra);
}

export function liveNonce(): string {
  return randomBytes(8).toString("hex");
}
