/**
 * Experiment B5's bounded hosted transport. It deliberately does not extend the
 * older C router: B5 requires an explicit reasoning variant, and every completed
 * assistant must report that same variant from the host's own context record.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LivePreflight } from "./experiment-c-live.js";

export const B5_CLI_VERSION = "2.0.31" as const;
export const B5_MODEL = Object.freeze({
  providerID: "github-copilot",
  modelID: "mai-code-2",
  variant: "max",
});
export const B5_ROUTE_ID = `${B5_MODEL.providerID}/${B5_MODEL.modelID}#${B5_MODEL.variant}` as const;

export async function probeB5Preflight(): Promise<LivePreflight> {
  const version = await cli(["--version"], 10_000);
  const cliVersion = /^opencode v([0-9.]+)\s*$/u.exec(version.stdout)?.[1] ?? null;
  const cliVersionMatchesPin = !version.timedOut && version.code === 0 && cliVersion === B5_CLI_VERSION;
  const inventory = new Set<string>();
  if (!cliVersionMatchesPin) return { cliVersion, cliVersionMatchesPin, inventory, failure: "host-cli-version-unavailable-or-mismatch" };

  const listing = await cli(["api", "model.list"], 30_000);
  const entries = !listing.timedOut && listing.code === 0 ? asArray(parseJsonLoose(listing.stdout)) : null;
  if (!entries) return { cliVersion, cliVersionMatchesPin, inventory, failure: "host-model-inventory-unavailable" };
  const matches = entries.filter((entry) => {
    if (!entry || typeof entry !== "object") return false;
    const model = entry as Record<string, unknown>;
    return model.providerID === B5_MODEL.providerID && model.modelID === B5_MODEL.modelID;
  }) as Record<string, unknown>[];
  const model = matches[0];
  if (matches.length === 1 && model?.enabled === true && Array.isArray(model.variants) &&
      model.variants.some((variant) => variant?.id === B5_MODEL.variant)) {
    inventory.add(`${B5_MODEL.providerID}/${B5_MODEL.modelID}`);
  }
  return { cliVersion, cliVersionMatchesPin, inventory, failure: null };
}

export interface B5LiveObservation {
  readonly kind: "model-call";
  readonly role: "reviewer" | "worker-intent" | "repair";
  readonly promptSha256: string;
  readonly outcome: "pass" | "fail" | "timeout" | "transport-unavailable";
  readonly failReason: string | null;
  readonly steps: readonly string[];
  readonly durationMs: number;
  readonly sessionHash: string | null;
  readonly effectiveModel: B5EffectiveModel | null;
  readonly effectiveComparison: B5EffectiveComparison | null;
  readonly lastAssistantBytes: number | null;
  readonly lastAssistantSha256: string | null;
  readonly taskVerified: boolean;
  readonly denyAllPermissions: "verified" | "not-dispatched";
  readonly cliVersion: string;
}

export interface B5EffectiveModel {
  readonly providerID: string;
  readonly modelID: string;
  readonly variant: string | null;
  readonly source: "host-context-api";
}

export interface B5EffectiveComparison {
  readonly match: boolean;
  readonly reason: "matched" | "effective-metadata-absent" | "effective-model-mismatch" | "effective-variant-mismatch";
  readonly expected: string;
  readonly observed: string | null;
}

export interface B5LiveCall<T> {
  readonly observation: B5LiveObservation;
  readonly answer: T | null;
}

export interface B5LiveOptions<T> {
  readonly role: B5LiveObservation["role"];
  readonly prompt: string;
  readonly parse: (answer: string) => T | null;
  readonly laneTimeoutMs: number;
  readonly nonce: string;
  readonly inventory: ReadonlySet<string>;
  readonly cliVersion: string;
}

interface CliResult {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
}

interface CompletedAssistant {
  readonly model: B5EffectiveModel;
  readonly bytes: number;
  readonly sha256: string;
  readonly text: string;
}

const CALL_TIMEOUT_MS = 30_000;
const OUTPUT_CAP_BYTES = 2_000_000;
const POLL_INTERVAL_MS = 2_000;

export function b5SessionCreateBody(workspace: string) {
  return Object.freeze({
    title: "self-kernel-experiment-b5",
    agent: "plan",
    location: { directory: workspace },
    model: {
      providerID: B5_MODEL.providerID,
      id: B5_MODEL.modelID,
      variant: B5_MODEL.variant,
    },
    permissions: [{ action: "*", resource: "*", effect: "deny" }],
  });
}

export function hasExactB5DenyAllRule(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  const envelope = record["data"];
  const candidates = [
    record["permissions"],
    envelope && typeof envelope === "object" ? (envelope as Record<string, unknown>)["permissions"] : undefined,
  ];
  return candidates.some((permissions) => {
    if (!Array.isArray(permissions) || permissions.length !== 1) return false;
    const rule = permissions[0];
    if (!rule || typeof rule !== "object") return false;
    const keys = Object.keys(rule as Record<string, unknown>).sort();
    return keys.join(",") === "action,effect,resource" &&
      (rule as Record<string, unknown>)["action"] === "*" &&
      (rule as Record<string, unknown>)["resource"] === "*" &&
      (rule as Record<string, unknown>)["effect"] === "deny";
  });
}

export function compareB5EffectiveModel(observed: B5EffectiveModel | null): B5EffectiveComparison {
  if (!observed) {
    return {
      match: false,
      reason: "effective-metadata-absent",
      expected: B5_ROUTE_ID,
      observed: null,
    };
  }
  const observedId = `${observed.providerID}/${observed.modelID}#${observed.variant ?? "missing"}`;
  if (observed.providerID !== B5_MODEL.providerID || observed.modelID !== B5_MODEL.modelID) {
    return { match: false, reason: "effective-model-mismatch", expected: B5_ROUTE_ID, observed: observedId };
  }
  if (observed.variant !== B5_MODEL.variant) {
    return { match: false, reason: "effective-variant-mismatch", expected: B5_ROUTE_ID, observed: observedId };
  }
  return { match: true, reason: "matched", expected: B5_ROUTE_ID, observed: observedId };
}

/** Inspect one host context array; the last completed assistant is authoritative. */
export function readB5Context(value: unknown): {
  terminalIdle: string | null;
  assistant: CompletedAssistant | null;
} {
  const entries = asArray(value);
  if (!entries) return { terminalIdle: null, assistant: null };
  const last = entries.at(-1);
  const terminalIdle = last && typeof last === "object" &&
    (last as Record<string, unknown>)["type"] === "idle" &&
    typeof (last as Record<string, unknown>)["outcome"] === "string"
    ? String((last as Record<string, unknown>)["outcome"])
    : null;
  let assistant: CompletedAssistant | null = null;
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const record = entry as Record<string, unknown>;
    if (record["type"] !== "assistant" || record["finish"] !== "stop") continue;
    const model = record["model"];
    if (!model || typeof model !== "object") continue;
    const modelRecord = model as Record<string, unknown>;
    if (typeof modelRecord["providerID"] !== "string" || typeof modelRecord["id"] !== "string") continue;
    const serialized = JSON.stringify(record);
    assistant = {
      model: {
        providerID: modelRecord["providerID"],
        modelID: modelRecord["id"],
        variant: typeof modelRecord["variant"] === "string" ? modelRecord["variant"] : null,
        source: "host-context-api",
      },
      bytes: Buffer.byteLength(serialized),
      sha256: sha256(serialized),
      text: Array.isArray(record["content"])
        ? record["content"].map((part: unknown) => {
            if (!part || typeof part !== "object") return "";
            const value = part as Record<string, unknown>;
            return value["type"] === "text" && typeof value["text"] === "string" ? value["text"] : "";
          }).join("")
        : "",
    };
  }
  return { terminalIdle, assistant };
}

/** One isolated, no-retry call to the fixed MAI Code 2 max route. */
export async function runB5LiveCall<T>(options: B5LiveOptions<T>): Promise<B5LiveCall<T>> {
  const call = await collectB5LiveCall(options);
  if (!call.observation.steps.includes("session-remove-unconfirmed")) return call;
  return {
    answer: null,
    observation: {
      ...call.observation,
      outcome: "fail",
      failReason: call.observation.failReason ?? "host-session-cleanup-unconfirmed",
      taskVerified: false,
    },
  };
}

async function collectB5LiveCall<T>(options: B5LiveOptions<T>): Promise<B5LiveCall<T>> {
  const started = Date.now();
  const steps: string[] = [];
  const baseObservation = (extra: Partial<B5LiveObservation> = {}): B5LiveObservation => ({
    kind: "model-call",
    role: options.role,
    promptSha256: sha256(options.prompt),
    outcome: "transport-unavailable",
    failReason: null,
    steps,
    durationMs: Date.now() - started,
    sessionHash: null,
    effectiveModel: null,
    effectiveComparison: null,
    lastAssistantBytes: null,
    lastAssistantSha256: null,
    taskVerified: false,
    denyAllPermissions: "not-dispatched",
    cliVersion: options.cliVersion,
    ...extra,
  });

  if (options.cliVersion !== B5_CLI_VERSION) {
    return {
      answer: null,
      observation: baseObservation({ failReason: `cli-version-mismatch (target ${B5_CLI_VERSION})` }),
    };
  }
  const baseRouteId = `${B5_MODEL.providerID}/${B5_MODEL.modelID}`;
  if (!options.inventory.has(baseRouteId)) {
    return {
      answer: null,
      observation: baseObservation({ failReason: "host-model-route-unavailable" }),
    };
  }

  const workspace = await mkdtemp(join(tmpdir(), "self-kernel-b5-live-"));
  let createdSessionID: string | null = null;
  try {
    const create = await cli([
      "api", "session.create", "--data", JSON.stringify(b5SessionCreateBody(workspace)),
    ], withinDeadline(options.laneTimeoutMs, started));
    if (create.timedOut) return timedOut("session.create-timeout");
    if (create.code !== 0) return failed(normalizeHostFailure("session.create", create));
    const sessionID = readSessionID(parseJsonLoose(create.stdout));
    if (!sessionID) return failed("session.create-id-unreadable");
    createdSessionID = sessionID;
    const sessionHash = hashSession(options.nonce, sessionID);
    steps.push("created");

    const get = await cli([
      "api", "session.get", "--param", `sessionID=${sessionID}`,
    ], withinDeadline(options.laneTimeoutMs, started));
    if (get.timedOut) return timedOut("deny-all-verification-timeout", { sessionHash });
    if (get.code !== 0) return failed(normalizeHostFailure("deny-all-verification", get), { sessionHash });
    if (!hasExactB5DenyAllRule(parseJsonLoose(get.stdout))) {
      return failed("deny-all-not-verified", { sessionHash });
    }
    steps.push("deny-all-verified");
    const dispatched = {
      sessionHash,
      denyAllPermissions: "verified" as const,
    };

    const prompt = await cli([
      "api", "session.prompt", "--param", `sessionID=${sessionID}`,
      "--data", JSON.stringify({ text: options.prompt }),
    ], withinDeadline(options.laneTimeoutMs, started));
    if (prompt.timedOut) return timedOut("session.prompt-timeout", dispatched);
    if (prompt.code !== 0) return failed(normalizeHostFailure("session.prompt", prompt), dispatched);
    steps.push("prompted");

    while (Date.now() - started < options.laneTimeoutMs) {
      await cli([
        "api", "experimental.session.wait", "--param", `sessionID=${sessionID}`,
      ], withinDeadline(options.laneTimeoutMs, started));
      const remaining = options.laneTimeoutMs - (Date.now() - started);
      if (remaining <= 0) break;
      const context = await cli([
        "api", "session.context", "--param", `sessionID=${sessionID}`,
      ], Math.min(CALL_TIMEOUT_MS, remaining));
      if (context.timedOut) return timedOut("session.context-timeout", dispatched);
      if (context.code === 0) {
        const { terminalIdle, assistant } = readB5Context(parseJsonLoose(context.stdout));
        if (terminalIdle !== null) {
          steps.push(`idle:${terminalIdle}`);
          if (terminalIdle !== "succeeded") {
            const categorized = assistant ? normalizeHostFailure("host-outcome", {
              code: null,
              stdout: assistant.text,
              stderr: "",
              timedOut: false,
            }) : null;
            const retained = categorized && [
              "host-quota-or-rate-limit",
              "host-auth-unavailable",
              "host-model-unavailable",
              "host-connection-unavailable",
            ].includes(categorized) ? categorized : null;
            return failed(retained ?? `host-outcome-${terminalIdle}`, dispatched);
          }
          return settleContext(assistant, dispatched);
        }
      }
      const pause = Math.min(POLL_INTERVAL_MS, options.laneTimeoutMs - (Date.now() - started));
      if (pause > 0) await new Promise((resolve) => setTimeout(resolve, pause));
    }
    return timedOut("deadline-exceeded-without-idle", dispatched);
  } finally {
    if (createdSessionID) {
      const removed = await cli(["api", "session.remove", "--param", `sessionID=${createdSessionID}`], 5_000);
      steps.push(!removed.timedOut && removed.code === 0 ? "session-removed" : "session-remove-unconfirmed");
    }
    await rm(workspace, { recursive: true, force: true });
  }

  function failed(reason: string, extra: Partial<B5LiveObservation> = {}): B5LiveCall<T> {
    return {
      answer: null,
      observation: baseObservation({ ...extra, outcome: "fail", failReason: reason }),
    };
  }

  function timedOut(reason: string, extra: Partial<B5LiveObservation> = {}): B5LiveCall<T> {
    return {
      answer: null,
      observation: baseObservation({ ...extra, outcome: "timeout", failReason: reason }),
    };
  }

  function settleContext(
    assistant: CompletedAssistant | null,
    dispatched: Pick<B5LiveObservation, "sessionHash" | "denyAllPermissions">,
  ): B5LiveCall<T> {
    if (!assistant) return failed("effective-model-metadata-unavailable", dispatched);
    const effectiveComparison = compareB5EffectiveModel(assistant.model);
    steps.push("metadata-compared");
    const extra: Partial<B5LiveObservation> = {
      ...dispatched,
      effectiveModel: assistant.model,
      effectiveComparison,
      lastAssistantBytes: assistant.bytes,
      lastAssistantSha256: assistant.sha256,
    };
    if (!effectiveComparison.match) return failed(effectiveComparison.reason, extra);
    steps.push("matched");
    let answer: T | null = null;
    try {
      answer = options.parse(assistant.text);
    } catch {
      answer = null;
    }
    if (answer === null) return failed("task-result-mismatch", extra);
    return {
      answer,
      observation: baseObservation({
        ...extra,
        outcome: "pass",
        failReason: null,
        taskVerified: true,
      }),
    };
  }
}

export function parseB5Verdict(text: string): "APPROVE" | "REJECT" | null {
  const value = text.trim();
  return value === "APPROVE" || value === "REJECT" ? value : null;
}

export function parseB5Intent(text: string): "ADVANCE" | "WAIT" | null {
  const value = text.trim();
  return value === "ADVANCE" || value === "WAIT" ? value : null;
}

export function normalizeHostFailure(stage: string, result: CliResult): string {
  const text = `${result.stdout}\n${result.stderr}`.toLowerCase();
  if (/(?:insufficient[_ -]?quota|quota exceeded|rate[ -]?limit|\b429\b)/u.test(text)) {
    return "host-quota-or-rate-limit";
  }
  if (/(?:unauthorized|forbidden|authentication|\bauth\b)/u.test(text)) {
    return "host-auth-unavailable";
  }
  if (/(?:model.*not found|model.*unavailable|unknown model)/u.test(text)) {
    return "host-model-unavailable";
  }
  if (/(?:connection refused|econnrefused|server.*unavailable)/u.test(text)) {
    return "host-connection-unavailable";
  }
  return `${stage}-exit-${String(result.code)}`;
}

async function cli(args: readonly string[], timeoutMs: number): Promise<CliResult> {
  return await new Promise<CliResult>((resolve) => {
    const child = spawn("opencode", args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, Math.max(1, timeoutMs));
    child.stdout.on("data", (chunk: Buffer) => {
      if (stdout.length < OUTPUT_CAP_BYTES) stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderr.length < 16_384) stderr += chunk.toString("utf8");
    });
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ code, stdout, stderr, timedOut });
    };
    child.on("error", () => finish(-1));
    child.on("close", finish);
  });
}

function withinDeadline(laneTimeoutMs: number, started: number): number {
  return Math.max(1, Math.min(CALL_TIMEOUT_MS, laneTimeoutMs - (Date.now() - started)));
}

function readSessionID(value: unknown): string | null {
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;
  const direct = record["id"] ?? record["sessionID"];
  if (typeof direct === "string" && direct) return direct;
  const data = record["data"];
  if (data && typeof data === "object") {
    const id = (data as Record<string, unknown>)["id"];
    if (typeof id === "string" && id) return id;
  }
  return null;
}

function asArray(value: unknown): unknown[] | null {
  if (Array.isArray(value)) return value;
  if (value && typeof value === "object" && Array.isArray((value as Record<string, unknown>)["data"])) {
    return (value as Record<string, unknown>)["data"] as unknown[];
  }
  return null;
}

function parseJsonLoose(text: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    let last: unknown = null;
    for (const line of trimmed.split("\n")) {
      try {
        last = JSON.parse(line.trim());
      } catch {
        /* non-JSON noise is ignored */
      }
    }
    return last;
  }
}

function hashSession(nonce: string, sessionID: string): string {
  return `sha256:${createHash("sha256").update(`self-kernel-b5:${nonce}:${sessionID}`).digest("hex")}`;
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}
