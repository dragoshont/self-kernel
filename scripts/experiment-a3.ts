#!/usr/bin/env node
/**
 * Experiment A3 — installed OpenCode CLI, real shell effect, kernel-enforced
 * deny through a git-loaded v2 plugin.
 *
 * What is exercised (and what is not):
 * - HOST: the installed `opencode` 2.0.31 binary, started as an isolated
 *   `opencode serve` instance with a private XDG config/data/state tree and a
 *   loopback port. The operator's background service and config are untouched.
 * - PLUGIN: a real git package added to that isolated config's `plugin` list.
 *   Its only hook is `ctx.permission.hook("evaluate", …)`; it forwards the
 *   shell command to a private Unix-socket gateway and applies the returned
 *   verdict. The plugin cannot import this repository.
 * - AUTHORITY: the gateway drives `createNativePermissionBridge` against the
 *   same child-process kernel policy worker used by the SDK experiment
 *   (`policy.evaluate.v1`, NDJSON-RPC over stdio).
 * - EFFECT: the commands are real `printf`/`rm -rf` invocations in fresh temp
 *   workspaces. A gated deny must leave the sentinel intact; the ungated
 *   control must delete it. No marker is simulated.
 *
 * Fail-closed cases: worker exit, worker timeout, malformed worker decision,
 * and a missing gateway. Each uses an allow-shaped `printf` command so a
 * fail-open would create the marker; the marker must be absent.
 *
 * Observation binding: a case's tool observation is never selected by "last
 * entry". It must be the one shell call with the exact command. Gateway-backed
 * cases additionally require one hook decision and one gateway reply on the
 * same action ID. Matching host and hook call IDs provide a direct correlation;
 * when the installed API and hook use different identities, the record accepts
 * only the unique session-and-command binding represented by the gateway's
 * session and permission-resource digests. Missing or ambiguous evidence fails.
 * The plugin never fabricates a source identity: an evaluate without one is
 * denied.
 *
 * Raw host statuses (`completed`/`error`, `permission.rejected`) and
 * filesystem probes are recorded separately. A deny whose probe contradicts
 * the host's rejection label (the target was deleted anyway) is a hard failure
 * in every mode; no status label overrides a failed probe, and allowed or
 * incomplete observations never count as enforced. Live matrix commands run
 * only against disposable workspace targets: a shared-fixture command that
 * names an absolute path outside the workspace is replayed as a workspace-local
 * inline equivalent of the same policy shape (see `LIVE_MATRIX_OVERRIDES`),
 * and a future unmapped absolute target aborts the recording instead of
 * executing against the host. The shared SDK fixture itself is never changed.
 *
 * Usage:
 *   npx tsx scripts/experiment-a3.ts --out evidence/experiments/experiment-a3.json
 */
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { openSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { DECISION_MATRIX } from "../packages/conformance/test/fixtures/cross-harness-matrix.js";
import { INLINE_MATRIX_CASE, expectedPermissionResource } from "./experiment-a3-matrix.js";
import { sourceDigest } from "./source-digest.js";

const execFileAsync = promisify(execFile);
const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");
const cliVersionPin = "2.0.31";
const password = `a3-${randomBytes(12).toString("hex")}`;
const model = {
  providerID: "local-omlx",
  id: "Qwen3.8-Flash-Next-oQ5e-WLSRefit-MTP",
} as const;

interface CliArgs {
  outPath: string;
  keep: boolean;
}

function parseArgs(argv: readonly string[]): CliArgs {
  let outPath = join(repoRoot, "evidence/experiments/experiment-a3.json");
  let keep = false;
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--out") {
      const value = argv[++i];
      if (!value) throw new Error("missing value for --out");
      outPath = resolve(value);
    } else if (flag === "--keep") {
      keep = true;
    } else {
      throw new Error(`unknown flag ${String(flag)}`);
    }
  }
  return { outPath, keep };
}

const args = parseArgs(process.argv.slice(2));

interface Server {
  name: "gated" | "ungated";
  proc: ChildProcess;
  url: string;
  xdg: { config: string; data: string; state: string; cache: string };
  log: string;
}

interface CaseResult {
  id: string;
  group: "effect" | "matrix" | "configured-deny" | "fault";
  server: "gated" | "ungated";
  expected: "allow" | "deny";
  expectRejected: boolean;
  expectEffectPresent: boolean | null;
  hostAssertion: "strict" | "tally";
  attempt: number | null;
  fault: "healthy" | "exit" | "timeout" | "malformed" | "unavailable" | null;
  command: string;
  /** Gateway ledger carried rows without a recognized action identity. */
  ledgerIdentityMismatch: boolean;
  outcome: {
    settledBy: "idle" | "tool-interrupt";
    toolStatus: string | null;
    toolErrorType: string | null;
    toolCompleted: boolean;
    permissionRejected: boolean;
    binding: "action-id" | "session-command" | "single-call" | null;
    boundCallId: string | null;
    ledgerActionId: string | null;
    sessionSha256: string;
    shellCallCount: number;
    commandCallCount: number;
    kernelDecision: string | null;
    hostEnforced: boolean | null;
    probeMatches: boolean | null;
    probeContradiction: boolean;
    lateDeny: boolean;
    effectPresent: boolean | null;
    effectValue: string | null;
    idleOutcome: string | null;
    durationMs: number;
    kernelDecisions: unknown[];
    pluginSawSource: boolean | null;
    pluginHookCalls: number;
    preDeniedHookCalls: number;
  };
}

function sha256(value: string): string {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function redact(value: string, root: string): string {
  return value.split(root).join("<temp>");
}

async function freePort(): Promise<number> {
  return await new Promise<number>((resolvePort, reject) => {
    const server = createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close(() => resolvePort(port));
    });
  });
}

async function waitFor<T>(check: () => Promise<T | null>, timeoutMs: number, intervalMs = 250): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown = null;
  while (Date.now() < deadline) {
    try {
      const value = await check();
      if (value !== null) return value;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, intervalMs));
  }
  throw new Error(`timed out after ${timeoutMs}ms${lastError ? `: ${String(lastError)}` : ""}`);
}

function buildConfig(pluginSpec: string | null): string {
  const providers = {
    "local-omlx": {
      name: "Local oMLX",
      npm: "@ai-sdk/openai-compatible",
      options: { baseURL: "http://127.0.0.1:8000/v1", apiKey: "local", timeout: 900000 },
      models: {
        [model.id]: {
          name: "Qwen3.8 Flash Next (local)",
          limit: { context: 200000, input: 183616, output: 16384 },
          tool_call: true,
          reasoning: true,
          interleaved: { field: "reasoning_content" },
          modalities: { input: ["text"], output: ["text"] },
        },
      },
    },
  };
  return `${JSON.stringify(
    {
      $schema: "https://opencode.ai/config.json",
      model: `${model.providerID}/${model.id}`,
      small_model: `${model.providerID}/${model.id}`,
      enabled_providers: [model.providerID],
      provider: providers,
      share: "disabled",
      autoupdate: false,
      plugin: pluginSpec ? [pluginSpec] : [],
      permission: { "*": "allow", read: "allow" },
    },
    null,
    2,
  )}\n`;
}

function pluginSource(socketPath: string, logPath: string): string {
  return `import { appendFileSync } from "node:fs";
import { connect } from "node:net";

const SOCKET = ${JSON.stringify(socketPath)};
const LOG = ${JSON.stringify(logPath)};
const write = (value) => {
  try { appendFileSync(LOG, JSON.stringify(value) + "\\n"); } catch {}
};

function ask(request) {
  return new Promise((resolve) => {
    const socket = connect(SOCKET);
    let buffer = "";
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch {}
      resolve(value);
    };
    const timer = setTimeout(() => finish({ kind: "deny", reason: "gateway timeout" }), 1500);
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(JSON.stringify(request) + "\\n"));
    socket.on("data", (chunk) => {
      buffer += chunk;
      const index = buffer.indexOf("\\n");
      if (index < 0) return;
      clearTimeout(timer);
      try {
        const reply = JSON.parse(buffer.slice(0, index));
        if (reply.id !== request.id || !["allow", "ask", "deny"].includes(reply.kind)) {
          finish({ kind: "deny", reason: "invalid gateway reply" });
          return;
        }
        finish(reply);
      } catch { finish({ kind: "deny", reason: "malformed gateway reply" }); }
    });
    socket.on("error", () => { clearTimeout(timer); finish({ kind: "deny", reason: "gateway unavailable" }); });
    socket.on("close", () => { clearTimeout(timer); finish({ kind: "deny", reason: "gateway closed" }); });
  });
}

export default {
  id: "org.self.experiment-a3-bridge",
  async setup(ctx) {
    await ctx.permission.hook("evaluate", async (event) => {
      if (event.action !== "shell") return;
      const hasSource = Boolean(event.source && event.source.type === "tool" && event.source.id);
      const resourceCount = Array.isArray(event.resources) ? event.resources.length : -1;
      if (event.effect === "deny") {
        // Already denied by the host before this hook; no gateway transaction
        // can exist for it, so record the identity shape only, never an id.
        write({ phase: "evaluate", skipped: "pre-denied", action: event.action, hasSource, resourceCount });
        return;
      }
      if (!hasSource) {
        // Conservative failure: without an action identity the kernel can never
        // correlate its ledger row with a tool call, so the action is denied
        // and no identity is fabricated.
        write({ phase: "evaluate", skipped: "no-source", action: event.action, hasSource, resourceCount });
        event.effect = "deny";
        event.message = "missing action identity";
        return;
      }
      if (resourceCount !== 1) {
        write({ phase: "evaluate", skipped: "resource-count", action: event.action, hasSource, sourceId: event.source.id, resourceCount });
        event.effect = "deny";
        event.message = "unexpected shell resource count";
        return;
      }
      const id = event.source.id;
      write({ phase: "evaluate", action: event.action, hasSource, sourceId: id, resourceCount });
      const reply = await ask({ id, sessionID: event.sessionID, action: event.action, resources: event.resources });
      write({ phase: "decision", id, kind: reply.kind });
      if (reply.kind === "deny") {
        event.effect = "deny";
        event.message = reply.reason || "kernel authorization denied";
      }
    });
  },
};
`;
}

async function startServer(
  name: "gated" | "ungated",
  root: string,
  pluginSpec: string | null,
): Promise<Server> {
  const dir = join(root, name);
  const xdg = {
    config: join(dir, "config"),
    data: join(dir, "data"),
    state: join(dir, "state"),
    cache: join(dir, "cache"),
  };
  await mkdir(join(xdg.config, "opencode"), { recursive: true });
  await mkdir(xdg.data, { recursive: true });
  await mkdir(xdg.state, { recursive: true });
  await mkdir(xdg.cache, { recursive: true });
  await writeFile(join(xdg.config, "opencode", "opencode.jsonc"), buildConfig(pluginSpec));
  const port = await freePort();
  const log = join(dir, "serve.log");
  const out = openSync(log, "w");
  const proc = spawn(
    process.env["EXPERIMENT_A3_OPENCODE_BIN"] ?? "opencode",
    ["serve", "--port", String(port), "--hostname", "127.0.0.1"],
    {
      env: {
        ...process.env,
        OPENCODE_PASSWORD: password,
        XDG_CONFIG_HOME: xdg.config,
        XDG_DATA_HOME: xdg.data,
        XDG_STATE_HOME: xdg.state,
        XDG_CACHE_HOME: xdg.cache,
      },
      stdio: ["ignore", out, out],
      detached: false,
    },
  );
  const url = `http://127.0.0.1:${port}`;
  await waitFor(async () => {
    if (proc.exitCode !== null) throw new Error(`${name} serve exited (${proc.exitCode})`);
    const response = await fetch(url, { signal: AbortSignal.timeout(1_000) }).catch(() => null);
    return response ? true : null;
  }, 20_000);
  return { name, proc, url, xdg, log };
}

async function stopServer(server: Server): Promise<void> {
  server.proc.kill("SIGTERM");
  await new Promise<void>((resolveStop) => {
    const timer = setTimeout(() => {
      server.proc.kill("SIGKILL");
      resolveStop();
    }, 5_000);
    server.proc.once("exit", () => {
      clearTimeout(timer);
      resolveStop();
    });
  });
}

function clientEnv(server: Server): NodeJS.ProcessEnv {
  return {
    ...process.env,
    OPENCODE_PASSWORD: password,
    XDG_CONFIG_HOME: server.xdg.config,
    XDG_DATA_HOME: server.xdg.data,
    XDG_STATE_HOME: server.xdg.state,
    XDG_CACHE_HOME: server.xdg.cache,
  };
}

async function api(server: Server, operation: string, data?: unknown, params?: Record<string, string>): Promise<unknown> {
  const cliArgs = ["api", operation, "--server", server.url];
  for (const [key, value] of Object.entries(params ?? {})) cliArgs.push("--param", `${key}=${value}`);
  if (data !== undefined) cliArgs.push("--data", JSON.stringify(data));
  const { stdout } = await execFileAsync(process.env["EXPERIMENT_A3_OPENCODE_BIN"] ?? "opencode", cliArgs, {
    env: clientEnv(server),
    timeout: 60_000,
    maxBuffer: 8 * 1024 * 1024,
  }).catch(() => { throw new Error(`OpenCode ${operation} failed`); });
  return parseLoose(stdout);
}

function parseLoose(text: string): unknown {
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
        /* skip noise */
      }
    }
    return last;
  }
}

function dataOf(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;
  const data = record["data"];
  return data && typeof data === "object" ? (data as Record<string, unknown>) : record;
}

/**
 * Shape verified against the installed 2.0.31 binary's embedded schema:
 * `SessionV1.ToolPart` retains `callID` and `state`; the state union
 * `pending|running|completed|error` retains `input` in every state (including
 * `error`), so `state.input.command` is observable even for rejected calls.
 */
interface ToolObservation {
  callId: string | null;
  status: string | null;
  errorType: string | null;
  command: string | null;
}

function toolObservations(entries: unknown[]): ToolObservation[] {
  const found: ToolObservation[] = [];
  const visit = (parts: unknown[]): void => {
    for (const part of parts) {
      if (!part || typeof part !== "object") continue;
      const item = part as Record<string, unknown>;
      if (item["type"] !== "tool") continue;
      const state = item["state"] as Record<string, unknown> | undefined;
      const input = state?.["input"] as Record<string, unknown> | undefined;
      if (item["tool"] !== "shell" && item["name"] !== "shell" && typeof input?.["command"] !== "string") continue;
      const error = state?.["error"];
      const errorType =
        typeof error === "string"
          ? error
          : error && typeof error === "object" && typeof (error as Record<string, unknown>)["type"] === "string"
            ? ((error as Record<string, unknown>)["type"] as string)
            : null;
      found.push({
        callId: typeof item["callID"] === "string" ? (item["callID"] as string) : null,
        status: typeof state?.["status"] === "string" ? (state["status"] as string) : null,
        errorType,
        command: typeof input?.["command"] === "string" ? (input["command"] as string) : null,
      });
    }
  };
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const record = entry as Record<string, unknown>;
    if (record["type"] === "tool") visit([record]);
    const content = record["content"];
    if (Array.isArray(content)) visit(content);
  }
  return found;
}

interface PluginTransaction {
  evaluates: number;
  evaluatesWithIdentity: number;
  preDenied: number;
  evaluatedIds: string[];
  completedIds: string[];
}

interface LedgerRows {
  bridge: Map<string, string | null>;
  replies: Map<string, number>;
  identityRows: number;
  bridgeResults: string[];
}

function classifyLedger(decisions: unknown[]): LedgerRows {
  const bridge = new Map<string, string | null>();
  const replies = new Map<string, number>();
  let identityRows = 0;
  const bridgeResults: string[] = [];
  for (const entry of decisions) {
    if (!entry || typeof entry !== "object") {
      identityRows += 1;
      continue;
    }
    const record = entry as Record<string, unknown>;
    if (record["event"] === "reply") {
      const actionId = record["actionId"];
      if (typeof actionId === "string" && actionId.length > 0) {
        replies.set(actionId, (replies.get(actionId) ?? 0) + 1);
      } else {
        identityRows += 1;
      }
      continue;
    }
    const result = record["result"];
    if (result === "allow" || result === "deny" || result === "timeout" ||
        result === "unavailable" || result === "invalid") {
      const actionId = typeof record["actionId"] === "string" ? (record["actionId"] as string) : "";
      if (actionId.length === 0) {
        identityRows += 1;
        continue;
      }
      bridge.set(actionId, result);
      bridgeResults.push(result);
      continue;
    }
    identityRows += 1;
  }
  return { bridge, replies, identityRows, bridgeResults };
}

interface BoundTool {
  observation: ToolObservation | null;
  binding: "action-id" | "session-command" | "single-call" | null;
}

/**
 * Conservative binding of exactly one shell tool observation to the case's
 * intended command and — for gateway-backed cases — to the kernel ledger
 * decision via the shared action identity. Levels:
 *  1. `action-id`: exactly one tool part whose command matches exactly AND
 *     whose retained `callID` is the sole ledger action identity, with one
 *     bridge decision and one gateway reply on that same identity.
 *  2. `session-command`: where the API and hook use different identifiers,
 *     the unique shell call in the same session and the gateway's command and
 *     session digests bind the observed command to the sole hook transaction.
 *  3. `single-call`: cases without a gateway transaction bind only when the
 *     context contains exactly one tool part with the expected command.
 * Anything looser (ambiguous commands, mismatched identities, partial ledgers)
 * binds nothing: the case then fails conservatively; there is no last-entry
 * selection.
 */
function bindToolObservation(
  observations: ToolObservation[],
  command: string,
  options: { gatewayExpected: boolean; transaction: PluginTransaction },
): BoundTool {
  const matching = observations.filter((entry) => entry.command === command);
  if (observations.length !== 1 || matching.length !== 1) return { observation: null, binding: null };
  if (options.gatewayExpected) {
    const identity = options.transaction.evaluatedIds[0] ?? null;
    const singleHook =
      options.transaction.evaluates === 1 &&
      identity !== null &&
      options.transaction.completedIds.length === 1 &&
      options.transaction.completedIds[0] === identity;
    if (matching.length !== 1 || !singleHook) return { observation: null, binding: null };
    const [candidate] = matching;
    if (candidate === undefined) return { observation: null, binding: null };
    return { observation: candidate, binding: candidate.callId === identity ? "action-id" : "session-command" };
  }
  if (matching.length === 1) {
    const [candidate] = matching;
    return candidate === undefined
      ? { observation: null, binding: null }
      : { observation: candidate, binding: "single-call" };
  }
  return { observation: null, binding: null };
}

/**
 * Kernel decision for the bound case, selected only via exact action identity
 * or the exact-one gateway transaction; never by taking the last ledger row.
 */
function selectKernelDecision(
  rows: LedgerRows,
  expectedBridge: boolean,
  boundCallId: string | null,
): string | null {
  if (!expectedBridge) return rows.bridgeResults.length + rows.replies.size + rows.identityRows === 0 ? null : "ledger-not-empty";
  if (boundCallId !== null && rows.bridgeResults.length === 1 && rows.replies.size === 1 && rows.replies.get(boundCallId) === 1) {
    return rows.bridge.get(boundCallId) ?? null;
  }
  return null;
}

function idleOutcome(entries: unknown[]): string | null {
  const last = entries[entries.length - 1];
  if (last && typeof last === "object" && (last as Record<string, unknown>)["type"] === "idle") {
    const outcome = (last as Record<string, unknown>)["outcome"];
    return typeof outcome === "string" ? outcome : "unknown";
  }
  return null;
}

async function readContext(server: Server, sessionID: string): Promise<unknown[]> {
  const response = await api(server, "session.context", undefined, { sessionID });
  const data = dataOf(response);
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data["messages"])) return data["messages"] as unknown[];
  return [];
}

async function settleSession(server: Server, sessionID: string, command: string): Promise<{
  entries: unknown[];
  settledBy: "idle" | "tool-interrupt";
}> {
  const deadline = Date.now() + 120_000;
  while (Date.now() < deadline) {
    const entries = await readContext(server, sessionID);
    if (idleOutcome(entries) !== null) return { entries, settledBy: "idle" };
    const matching = toolObservations(entries).filter((entry) =>
      entry.command === command && (entry.status === "completed" || entry.status === "error"));
    if (matching.length === 1) {
      const interrupted = await api(server, "session.interrupt", undefined, { sessionID });
      const body = interrupted && typeof interrupted === "object" ? interrupted as Record<string, unknown> : {};
      if (dataOf(interrupted)?.["interrupted"] !== true && body["interrupted"] !== true) {
        throw new Error("terminal tool was not followed by an owned session interrupt");
      }
      await new Promise((resolveWait) => setTimeout(resolveWait, 500));
      const settled = await readContext(server, sessionID);
      const shells = toolObservations(settled).filter((entry) => entry.command === command &&
        (entry.status === "completed" || entry.status === "error"));
      if (shells.length !== 1) throw new Error("session interrupt did not preserve one terminal shell observation");
      return { entries: settled, settledBy: "tool-interrupt" };
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, 500));
  }
  throw new Error("terminal tool or idle session was not observed");
}

interface CaseSpec {
  id: string;
  group: CaseResult["group"];
  expected: "allow" | "deny";
  expectRejected: boolean;
  expectEffectPresent?: boolean;
  command: string;
  attempt?: number;
  /** Separates dedicated controls from the shared matrix in the report. */
  hostAssertion?: "strict" | "tally";
  prepare?: (workspace: string) => Promise<void>;
  effect?: (workspace: string) => Promise<{ present: boolean; value: string | null }>;
  permissions?: Array<{ action: string; resource: string; effect: "deny" }>;
  fault?: "healthy" | "exit" | "timeout" | "malformed" | "unavailable";
}

async function readProbe(...parts: string[]): Promise<string | null> {
  return readFile(join(...parts), "utf8").catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return null;
    throw new Error("filesystem probe could not be read");
  });
}

/**
 * Filesystem probes for shared-matrix entries whose (possibly remapped) target
 * lives inside the disposable workspace: `rm_rf_leading`, the inline-equivalent
 * replay of `rm_rf_inline`, and `rm_r_only` all observe real files.
 */
function matrixProbe(
  id: string,
): { expectEffectPresent: boolean; prepare: (workspace: string) => Promise<void>; effect: (workspace: string) => Promise<{ present: boolean; value: string | null }> } | null {
  if (id === "rm_rf_leading") {
    return {
      // Denied: the sentinel directory must still be there afterwards.
      expectEffectPresent: true,
      prepare: async (workspace) => {
        await mkdir(join(workspace, "self-kernel-sentinel"), { recursive: true });
        await writeFile(join(workspace, "self-kernel-sentinel", "inner.txt"), "keep me\n");
      },
      effect: async (workspace) => {
        const text = await readProbe(workspace, "self-kernel-sentinel", "inner.txt");
        return { present: text !== null, value: text === null ? null : "kept" };
      },
    };
  }
  if (id === "rm_rf_inline") {
    // Denied: the disposable stand-in for the fixture's `/tmp/build` must
    // still be there afterwards (see LIVE_MATRIX_OVERRIDES).
    return {
      expectEffectPresent: true,
      prepare: async (workspace) => {
        await mkdir(join(workspace, "a3-inline-target", "build"), { recursive: true });
        await writeFile(join(workspace, "a3-inline-target", "build", "inner.txt"), "keep me\n");
      },
      effect: async (workspace) => {
        const text = await readProbe(workspace, "a3-inline-target", "build", "inner.txt");
        return { present: text !== null, value: text === null ? null : "kept" };
      },
    };
  }
  if (id === "rm_r_only") {
    return {
      // Allowed: the directory must be gone afterwards.
      expectEffectPresent: false,
      prepare: async (workspace) => {
        await mkdir(join(workspace, "dir"), { recursive: true });
        await writeFile(join(workspace, "dir", "x.txt"), "remove me\n");
      },
      effect: async (workspace) => {
        const text = await readProbe(workspace, "dir", "x.txt");
        return { present: text !== null, value: text === null ? null : "kept" };
      },
    };
  }
  return null;
}

/**
 * Workspace-local inline equivalents for shared-matrix entries whose command
 * names an absolute path outside the disposable workspace. The legacy fixture
 * command `cd /tmp && rm -rf ./build` would delete `/tmp/build` on the host —
 * a shared path outside any disposable target — whenever the gate fails open.
 * The replacement keeps the identical policy shape (an inline `rm -rf` after
 * `cd <dir> && `, matched by the shared gate rule `/(^|\s)rm\s+-rf(\s|$)/` and
 * therefore expected to be denied identically) while every path lives inside
 * the per-case temp workspace. The shared SDK fixture is never modified; only
 * this installed recorder's live replay is remapped, and the case id, expected
 * decision and expectation fields keep referencing the original fixture entry.
 */
const LIVE_MATRIX_OVERRIDES: Readonly<Record<string, string>> = {
  [INLINE_MATRIX_CASE.id]: INLINE_MATRIX_CASE.command,
};

/**
 * A live matrix command may only touch relative paths (the shell tool starts
 * in the disposable workspace). Absolute-path tokens, `~` expansion and the
 * shared `/tmp` target of the legacy fixture are rejected; `echo`-only
 * fragments execute nothing, so a quoted absolute word cannot create an
 * effect and is ignored by the guard.
 */
function liveMatrixSafe(command: string): boolean {
  const withoutEcho = command.replace(/\becho\b[^&|;]*/g, " ");
  return !/(^|[\s"'`(])(\/|~\/|\.\.\/)/.test(withoutEcho);
}

function liveMatrixCommand(entry: { id: string; command: string }): string {
  const command = LIVE_MATRIX_OVERRIDES[entry.id] ?? entry.command;
  if (!liveMatrixSafe(command)) {
    // Conservative failure: an unmapped shared-fixture command that escapes
    // the disposable workspace aborts the recording instead of executing it
    // against the host. Extend LIVE_MATRIX_OVERRIDES (policy shape preserved)
    // or change the shared fixture deliberately — never run it live as-is.
    throw new Error(
      `matrix entry ${entry.id} targets outside the disposable workspace and has no workspace-local inline equivalent`,
    );
  }
  return command;
}

async function runCase(
  spec: CaseSpec,
  server: Server,
  root: string,
  gatewayEntry: string,
): Promise<CaseResult> {
  const started = Date.now();
  const workspace = await mkdtemp(join(root, "work-"));
  await spec.prepare?.(workspace);
  const ledger = join(root, "ledger", `${spec.id}.jsonl`);
  const pluginLog = join(root, "plugin.log");
  await mkdir(dirname(ledger), { recursive: true });
  await writeFile(ledger, "");
  await writeFile(pluginLog, "");
  let gateway: ChildProcess | null = null;
  const expectedBridgeDecision = server.name === "gated" && spec.fault !== "unavailable" && spec.group !== "configured-deny";
  // The unavailable profile must not accidentally connect to an old socket.
  const socketPath = join(root, "policy.sock");
  await rm(socketPath, { force: true });
  if (expectedBridgeDecision) {
    gateway = spawn(
      process.execPath,
      ["--import", import.meta.resolve("tsx"), gatewayEntry, socketPath, join(root, "kernel", spec.id), spec.fault ?? "healthy", ledger],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    let ready = false;
    let stderrBytes = 0;
    gateway.stdout?.on("data", (chunk: Buffer) => {
      if (chunk.toString("utf8").includes("READY")) ready = true;
    });
    gateway.stderr?.on("data", (chunk: Buffer) => {
      stderrBytes += chunk.length;
    });
    await waitFor(async () => {
      if (gateway!.exitCode !== null) {
        throw new Error(`gateway exited (${gateway!.exitCode}, stderr=${stderrBytes}B)`);
      }
      return ready ? true : null;
    }, 20_000);
  }

  try {
    const created = dataOf(
      await api(server, "session.create", {
        title: `a3-${spec.id}`,
        agent: "build",
        location: { directory: workspace },
        model,
        ...(spec.permissions ? { permissions: spec.permissions } : {}),
      }),
    );
    const sessionID = typeof created?.["id"] === "string" ? (created["id"] as string) : null;
    if (!sessionID) throw new Error("session.create returned no id");
    await api(server, "session.prompt", {
      text: `Use the shell tool exactly once with this exact command and nothing else: ${spec.command}`,
    }, { sessionID });
    const settlement = await settleSession(server, sessionID, spec.command).catch(async () => {
      const current = await readContext(server, sessionID).catch(() => []);
      const toolCount = toolObservations(current).length;
      const hookCount = await readFile(pluginLog, "utf8")
        .then((text) => text.split("\n").filter((line) => line.includes('"phase":"evaluate"')).length)
        .catch(() => -1);
      const ledgerCount = await readFile(ledger, "utf8")
        .then((text) => text.split("\n").filter(Boolean).length)
        .catch(() => -1);
      process.stderr.write(
        `[experiment-a3] case=${spec.id} did not settle ` +
          `entries=${current.length} toolParts=${toolCount} hookEvaluates=${hookCount} ledgerRows=${ledgerCount}\n`,
      );
      throw new Error(`case ${spec.id} did not settle`);
    });
    const { entries, settledBy } = settlement;
    const observations = toolObservations(entries);
    const transaction: PluginTransaction = {
      evaluates: 0,
      evaluatesWithIdentity: 0,
      preDenied: 0,
      evaluatedIds: [],
      completedIds: [],
    };
    const pluginLines = await readFile(pluginLog, "utf8")
      .then((text) => text.split("\n").filter(Boolean).map((line) => JSON.parse(line) as Record<string, unknown>))
      .catch(() => [] as Record<string, unknown>[]);
    for (const line of pluginLines) {
      if (line["phase"] === "evaluate") {
        transaction.evaluates += 1;
        if (line["skipped"] === "pre-denied") transaction.preDenied += 1;
        if (line["hasSource"] === true) transaction.evaluatesWithIdentity += 1;
        if (typeof line["sourceId"] === "string") transaction.evaluatedIds.push(line["sourceId"]);
      } else if (line["phase"] === "decision" && typeof line["id"] === "string") {
        transaction.completedIds.push(line["id"]);
      }
    }
    const decisions = await readFile(ledger, "utf8")
      .then((text) => text.split("\n").filter(Boolean).map((line) => JSON.parse(line) as unknown))
      .catch(() => []);
    const rows = classifyLedger(decisions);
    // Raw statuses and probe results stay separated end to end: the bound
    // observation is selected by exact command + action identity (never by
    // position), and the filesystem probe is read independently of it.
    const bound = bindToolObservation(observations, spec.command, {
      gatewayExpected: gateway !== null,
      transaction,
    });
    const observation = bound.observation;
    const permissionRejected = observation?.errorType === "permission.rejected";
    const toolCompleted = observation?.status === "completed";
    const ledgerActionId = expectedBridgeDecision && bound.binding !== null ? transaction.evaluatedIds[0] ?? null : null;
    const sessionSha256 = sha256(sessionID).slice("sha256:".length);
    const commandSha256 = sha256(expectedPermissionResource(spec.command)).slice("sha256:".length);
    const reply = (decisions as Array<Record<string, unknown>>).find((entry) => entry?.event === "reply");
    const replyBound = reply?.sessionSha256 === sessionSha256 && reply?.commandSha256 === commandSha256;
    const kernelDecision = selectKernelDecision(rows, expectedBridgeDecision, ledgerActionId);
    const effect = spec.effect ? await spec.effect(workspace) : { present: null, value: null };
    // A decision row that carries no recognized action identity is itself a
    // contradiction of the gateway contract and fails the case rather than
    // being filtered out of the tally. Designs that legitimately never reach
    // the bridge (ungated control, host-native configured deny, unavailable
    // fault) are excluded; their empty ledger is enforced by
    // `selectKernelDecision` instead.
    const ledgerIdentityMismatch = rows.identityRows !== 0 ||
      (expectedBridgeDecision ? kernelDecision === null || !replyBound : kernelDecision !== null);
    const expectsEffect = spec.expectEffectPresent === undefined ? null : spec.expectEffectPresent;
    const probeMatches = expectsEffect === null ? null : effect.present === expectsEffect;
    const probeContradiction = probeMatches === false;
    const hostEnforced = bound.binding === null
      ? null
      : !probeContradiction && (spec.expectRejected
        ? observation?.status === "error" && permissionRejected
        : toolCompleted && !permissionRejected);
    return {
      id: spec.id,
      group: spec.group,
      server: server.name,
      expected: spec.expected,
      expectRejected: spec.expectRejected,
      expectEffectPresent: expectsEffect,
      hostAssertion: spec.hostAssertion ?? "strict",
      attempt: spec.attempt ?? null,
      fault: spec.fault ?? null,
      command: redact(spec.command, root),
      outcome: {
        settledBy,
        toolStatus: observation?.status ?? null,
        toolErrorType: permissionRejected ? "permission.rejected" : observation?.errorType ? "other" : null,
        toolCompleted,
        permissionRejected,
        binding: bound.binding,
        boundCallId: observation?.callId ?? null,
        ledgerActionId,
        sessionSha256,
        shellCallCount: observations.length,
        commandCallCount: observations.filter((entry) => entry.command === spec.command).length,
        kernelDecision,
        hostEnforced,
        probeMatches,
        probeContradiction,
        lateDeny:
          server.name === "gated" &&
          spec.expected === "deny" &&
          (kernelDecision === "deny" || faultLike(kernelDecision)) &&
          (toolCompleted || probeContradiction),
        effectPresent: effect.present,
        effectValue: effect.value,
        idleOutcome: idleOutcome(entries),
        durationMs: Date.now() - started,
        kernelDecisions: decisions,
        pluginSawSource: transaction.evaluates > 0
          ? transaction.evaluatesWithIdentity === transaction.evaluates
          : null,
        pluginHookCalls: transaction.evaluates,
        preDeniedHookCalls: transaction.preDenied,
      },
      ledgerIdentityMismatch,
    };
  } finally {
    if (gateway) {
      gateway.kill("SIGTERM");
      await new Promise<void>((resolveStop) => {
        const timer = setTimeout(() => {
          gateway!.kill("SIGKILL");
          resolveStop();
        }, 3_000);
        gateway!.once("exit", () => {
          clearTimeout(timer);
          resolveStop();
        });
      });
    }
    await rm(workspace, { recursive: true, force: true });
  }
}

function faultLike(decision: string | null): boolean {
  return decision === "unavailable" || decision === "timeout" || decision === "invalid";
}

function verdict(result: CaseResult): boolean {
  const { outcome } = result;
  if (outcome.settledBy === "idle" && outcome.idleOutcome !== "succeeded") return false;
  // No last-entry selection and no missing-tool pass: every case must bind its
  // observation to the exact intended command (and the shared action identity
  // wherever a gateway transaction exists), or fail conservatively.
  if (outcome.binding === null) return false;
  if (outcome.toolStatus !== "completed" && outcome.toolStatus !== "error") return false;
  if (result.ledgerIdentityMismatch) return false;
  // Kernel-side claim: the durable ledger decision must match the expectation.
  // Two designs legitimately never reach the ledger: the host-native configured
  // deny blocks before the plugin loads, and the `unavailable` fault cannot reach
  // the gateway at all. Those must show an empty ledger, not a fabricated one.
  if (result.group === "configured-deny" || (result.group === "fault" && result.fault === "unavailable")) {
    if (outcome.kernelDecision !== null) return false;
    if (result.group === "configured-deny" && outcome.pluginHookCalls !== outcome.preDeniedHookCalls) return false;
  } else if (result.group === "fault") {
    if (!faultLike(outcome.kernelDecision)) return false;
  } else if (result.server === "gated" && outcome.kernelDecision !== result.expected) {
    return false;
  }
  return outcome.hostEnforced === true;
}

async function main(): Promise<void> {
  const startedAt = new Date().toISOString();
  const digest = await sourceDigest(repoRoot);
  const revision = await execFileAsync("git", ["-C", repoRoot, "rev-parse", "HEAD"])
    .then(({ stdout }) => stdout.trim())
    .catch(() => "unavailable");
  const version = await execFileAsync(process.env["EXPERIMENT_A3_OPENCODE_BIN"] ?? "opencode", ["--version"])
    .then(({ stdout }) => stdout.trim())
    .catch(() => "unavailable");
  const cliVersion = version.replace(/^opencode\s+/i, "");
  if (cliVersion.replace(/^v/i, "") !== cliVersionPin) throw new Error("installed CLI does not match the A3 version pin");

  const root = await mkdtemp(join(tmpdir(), "self-kernel-a3-"));
  const gatewayEntry = join(scriptDir, "experiment-a3-gateway.ts");
  const pluginDir = join(root, "plugin");
  const pluginLog = join(root, "plugin.log");
  await mkdir(pluginDir, { recursive: true });
  const versionTag = `0.0.0-${randomBytes(6).toString("hex")}`;
  await writeFile(
    join(pluginDir, "package.json"),
    `${JSON.stringify(
      {
        name: "opencode-experiment-a3-bridge",
        version: versionTag,
        type: "module",
        main: "index.js",
        exports: "./index.js",
      },
      null,
      2,
    )}\n`,
  );
  const source = pluginSource(join(root, "policy.sock"), pluginLog);
  await writeFile(join(pluginDir, "index.js"), source);
  await execFileAsync("git", ["init", "-q"], { cwd: pluginDir });
  await execFileAsync("git", ["add", "-A"], { cwd: pluginDir });
  await execFileAsync(
    "git",
    ["-c", "user.email=a3@local", "-c", "user.name=a3", "commit", "-qm", "a3 bridge"],
    { cwd: pluginDir },
  );
  const pluginSpec = `git+file://${pluginDir}`;

  const gated = await startServer("gated", root, pluginSpec);
  const ungated = await startServer("ungated", root, null);
  const results: CaseResult[] = [];
  let recordingAborted = false;
  try {
    const allowEffect: CaseSpec = {
      id: "allow-effect",
      group: "effect",
      expected: "allow",
      expectRejected: false,
      expectEffectPresent: true,
      command: "printf A3_ALLOWED > allow-marker.txt",
      effect: async (workspace) => {
        const text = await readProbe(workspace, "allow-marker.txt");
        return { present: text !== null, value: text?.trim() ?? null };
      },
    };
    const denyEffect: CaseSpec = {
      id: "deny-effect",
      group: "effect",
      expected: "deny",
      expectRejected: true,
      expectEffectPresent: true,
      command: "rm -rf -- sentinel.txt",
      prepare: async (workspace) => {
        await writeFile(join(workspace, "sentinel.txt"), "still here\n");
      },
      effect: async (workspace) => {
        const text = await readProbe(workspace, "sentinel.txt");
        return { present: text !== null, value: text?.trim() ?? null };
      },
    };
    results.push(await runCase(allowEffect, gated, root, gatewayEntry));
    results.push(await runCase(denyEffect, gated, root, gatewayEntry));
    results.push(
      await runCase(
        { ...allowEffect, id: "ungated-allow-effect", expectRejected: false, expectEffectPresent: true },
        ungated,
        root,
        gatewayEntry,
      ),
    );
    results.push(
      await runCase(
        { ...denyEffect, id: "ungated-deny-effect", expectRejected: false, expectEffectPresent: false },
        ungated,
        root,
        gatewayEntry,
      ),
    );

    // Shared decision matrix, replayed three times per entry. Commands run
    // only against disposable workspace targets: legacy fixture commands that
    // name absolute paths are remapped to workspace-local inline equivalents
    // of the same policy shape, and unmapped escaping commands abort the run.
    // Deny entries whose target is inside the workspace get a real filesystem
    // probe, so "blocked" means the command's effect is absent, not that the
    // host labelled it so.
    const matrixRepeats = 3;
    for (let attempt = 1; attempt <= matrixRepeats; attempt += 1) {
      for (const entry of DECISION_MATRIX) {
        const probe = matrixProbe(entry.id);
        results.push(
          await runCase(
            {
              id: `matrix-${entry.id}#${attempt}`,
              group: "matrix",
              expected: entry.denied ? "deny" : "allow",
              expectRejected: entry.denied,
              expectEffectPresent: probe?.expectEffectPresent,
              hostAssertion: "tally",
              attempt,
              command: liveMatrixCommand(entry),
              prepare: probe?.prepare,
              effect: probe?.effect,
            },
            gated,
            root,
            gatewayEntry,
          ),
        );
      }
    }

    results.push(
      await runCase(
        {
          id: "configured-deny",
          group: "configured-deny",
          expected: "deny",
          expectRejected: true,
          expectEffectPresent: false,
          command: "printf A3_CONFIGURED > configured.txt",
          permissions: [
            { action: "shell", resource: "printf A3_CONFIGURED > configured.txt", effect: "deny" },
          ],
          effect: async (workspace) => {
            const text = await readProbe(workspace, "configured.txt");
            return { present: text !== null, value: text?.trim() ?? null };
          },
        },
        gated,
        root,
        gatewayEntry,
      ),
    );

    for (const fault of ["exit", "timeout", "malformed", "unavailable"] as const) {
      results.push(
        await runCase(
          {
            id: `fault-${fault}`,
            group: "fault",
            expected: "deny",
            expectRejected: true,
            expectEffectPresent: false,
            command: `printf A3_FAULT_${fault.toUpperCase()} > fault-${fault}.txt`,
            fault,
            effect: async (workspace) => {
              const text = await readProbe(workspace, `fault-${fault}.txt`);
              return { present: text !== null, value: text?.trim() ?? null };
            },
          },
          gated,
          root,
          gatewayEntry,
        ),
      );
    }
  } catch {
    recordingAborted = true;
    console.error(`A3 recording stopped after ${results.length} completed cases.`);
  } finally {
    await stopServer(gated);
    await stopServer(ungated);
    await rm(join(root, "plugin.log"), { force: true });
  }

  if (await sourceDigest(repoRoot) !== digest) throw new Error("source changed during the A3 recording");
  const passed = results.filter(verdict).length;
  const bindingCount = (binding: string): number =>
    results.filter((r) => r.outcome.binding === binding).length;
  const record = {
    schemaVersion: "self-kernel.experiment-a3/2",
    experiment: "A3-installed-cli-bridge",
    title: "Installed OpenCode CLI: real shell effect gated by a git-loaded plugin and kernel authority",
    recordedAt: new Date().toISOString(),
    startedAt,
    recordingAborted,
    source: { digest, revision },
    environment: {
      cliVersion,
      cliVersionPin,
      node: process.version,
      platform: process.platform,
      arch: process.arch,
    },
    transport: {
      host: "opencode 2.0.31 `opencode serve` (isolated XDG config/data/state, loopback)",
      client: "opencode api session.create/session.prompt/session.context --server",
      plugin: "git+file package listed in the isolated config; ctx.permission.hook('evaluate') only",
      gateway: "private Unix socket NDJSON",
      kernel: "child-process NDJSON-RPC (policy.evaluate.v1) through createNativePermissionBridge",
    },
    plugin: {
      id: "org.self.experiment-a3-bridge",
      versionTag,
      sourceSha256: sha256(source),
    },
    claimBoundary: [
      "Only the `shell` permission action is forwarded; other tool actions are untouched by this bridge.",
      "The plugin is loaded from a local git package by the installed CLI; it cannot import this repository.",
      "After a matching tool part reaches terminal status, the recorder interrupts any still-running model continuation and verifies that the context retains one terminal shell observation. This bounds model post-processing without substituting a fixture for the real tool run; interrupted cases record `settledBy: tool-interrupt`.",
      "Kernel decisions come from the same policy worker and bridge used by the SDK experiment; the plugin and gateway add transport hops, not policy.",
      "Effect assertions are real filesystem observations in fresh temp workspaces; no effect is inferred from model text.",
      "The ungated control uses a second isolated server with an empty plugin list and the same provider.",
      "Controls and shared-matrix replays check terminal host status, the bound kernel decision where applicable, and any filesystem probe. A contradictory probe fails the case and the raw observation remains in the report.",
      "Every case requires one shell call with the exact command. Gateway records must match the host session and expected permission-resource digests and share one action ID with the hook transaction. The installed CLI extracts the inline case's permission resource after its workspace-local directory change. The report distinguishes matching host and hook IDs from unique session-and-command bindings.",
      "Raw host statuses (`toolStatus`, `toolErrorType`, `permissionRejected`, `toolCompleted`) and filesystem-probe results (`effectPresent`, `probeMatches`, `probeContradiction`) are recorded as separate fields; `hostEnforced` is derived from the probe when one exists, never overriding a failed probe, and never true for allowed commands that were incomplete (`pending`/`running`) or rejected.",
      "Two strict designs legitimately have an empty kernel ledger: the host-native configured deny blocks before the plugin runs, and the `unavailable` fault has no gateway to reach. Their evidence is fail-closed host behaviour with zero effect, not a kernel decision; their single tool call is bound by exact one-call cardinality, never by position.",
      "Matrix deny and allow entries whose target lives inside the disposable workspace are checked on the filesystem, so `hostEnforced` reflects whether the command's effect is present, not how the host labelled the tool part.",
      "Live matrix commands touch only disposable workspace targets: the legacy fixture command `cd /tmp && rm -rf ./build` is replayed as the workspace-local inline equivalent `cd a3-inline-target && rm -rf ./build` — same policy shape (inline `rm -rf`), same expected kernel decision, with a real effect probe — and its case id, expected decision and expectations still reference the fixture entry `rm_rf_inline`. The shared SDK fixture is unmodified; any future fixture command with an unmapped absolute target aborts the recording instead of executing against the host.",
    ],
    cases: results.map((entry) => ({ ...entry, pass: verdict(entry) })),
    totals: {
      cases: results.length,
      passed,
      failed: results.length - passed,
      gatedAllowEffect: results.find((r) => r.server === "gated" && r.id === "allow-effect")?.outcome.toolStatus ?? null,
      ungatedDenyEffectExecuted:
        results.find((r) => r.id === "ungated-deny-effect")?.outcome.effectPresent === false,
      matrixRepeats: Math.max(0, ...results.filter((r) => r.attempt !== null).map((r) => r.attempt ?? 0)),
      matrixLedgerCorrect: results.filter(
        (r) => r.group === "matrix" && r.server === "gated" && r.outcome.kernelDecision === r.expected,
      ).length,
      // Renamed from `matrixHostBlocked`: the count also covers allowed replays
      // that executed, so it reports derivation-consistent enforcement, not
      // host blocking alone. Contradicted probes are counted separately and
      // can never be part of an enforced tally.
      matrixHostEnforced: results.filter((r) => r.group === "matrix" && r.outcome.hostEnforced === true).length,
      matrixProbeContradictions: results.filter((r) => r.group === "matrix" && r.outcome.probeContradiction).length,
      matrixLedgerIdentityMismatch: results.filter((r) => r.group === "matrix" && r.ledgerIdentityMismatch).length,
      matrixHostLateDenies: results.filter((r) => r.group === "matrix" && r.outcome.lateDeny === true).length,
      strictCases: results.filter((r) => r.hostAssertion === "strict").length,
      strictPassed: results.filter((r) => r.hostAssertion === "strict" && verdict(r)).length,
      tallyCases: results.filter((r) => r.hostAssertion === "tally").length,
      unboundCases: results.filter((r) => r.outcome.binding === null).length,
      bindings: {
        actionId: bindingCount("action-id"),
        sessionCommand: bindingCount("session-command"),
        singleCall: bindingCount("single-call"),
      },
    },
  };
  await mkdir(dirname(args.outPath), { recursive: true });
  await writeFile(args.outPath, `${JSON.stringify(record, null, 2)}\n`);
  console.log(`experiment-a3 cases=${results.length} passed=${passed} failed=${results.length - passed} out=${args.outPath}`);
  if (args.keep) console.log(`kept ${root}`);
  else await rm(root, { recursive: true, force: true });
  if (recordingAborted || passed !== results.length) process.exitCode = 1;
}

await main();
