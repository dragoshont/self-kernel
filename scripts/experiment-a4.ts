#!/usr/bin/env node
/**
 * Experiment A4 — an installed OpenCode V2 plugin exposes one fixed adapter
 * promotion operation, backed by the unmodified self-kernel review policy and
 * durable gate.
 *
 * Safe modes:
 *   --mode offline         Unix-socket + durable-kernel fixture only; no host.
 *   --mode host-preflight Pinned isolated host schema/route/session checks. No model.
 *   --mode location-preflight
 *                         Pinned background-service checks from a disposable
 *                         location config. No credential copy and no model.
 * Opt-in hosted modes:
 *   --mode live-isolated --confirm-hosted
 *                         Prompts github-copilot/mai-code-2 at variant max once.
 *                         The recorder refuses unpinned hosts and any route/auth
 *                         blocker before session.prompt. It never falls back.
 * For live auth, reuse an operator-owned disposable `--isolated-xdg-root`; the
 * recorder never copies credentials from the active background service.
 *
 * The installed host has no direct custom-tool execution operation in 2.0.31;
 * `session.prompt` is the supported hosted trigger. Preflight modes prove only
 * config/schema/inventory/session prerequisites; they never claim that a plugin
 * loaded. Location mode cannot copy the background service's provider secret:
 * it writes one disposable V2 config with only the A4 plugin and permission rules,
 * verifies config discovery, and lets the existing service retain authentication.
 * Live modes are deliberately not run by offline tests or by default.
 */
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, openSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { createServer } from "node:net";
import {
  A4_AGENT_ID,
  A4PromotionController,
  startA4Gateway,
  type A4HostBinding,
} from "./experiment-a4-kernel.js";
import {
  A4_HOST_PIN,
  A4_MODEL,
  A4_OPERATION,
  A4_PERMISSION_ACTION,
  A4_PERMISSION_RESOURCE,
  A4_PLUGIN_API_PIN,
  A4_PLUGIN_ID,
  A4_PROTOCOL,
  A4_REPLY_SCHEMA,
  A4_REQUEST_SCHEMA,
  A4_TOOL_INPUT_SCHEMA,
  A4_TOOL_NAME,
  A4_TOOL_OUTPUT_SCHEMA,
  a4HostConfig,
  a4PluginSource,
  a4ToolObservations,
  assistantModels,
  exactModelRef,
  hasExactA4Permissions,
  inspectA4LocationConfig,
  inspectA4PluginInventory,
  inspectA4RouteInventory,
  inspectPinnedOpenApi,
  parsePromotionReply,
  sha256Hex,
  terminalIdle,
  type A4PromotionRequest,
  type OpenApiPinResult,
} from "./experiment-a4-protocol.js";
import { sourceDigest } from "./source-digest.js";

const execFileAsync = promisify(execFile);
const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");
const binDefault = process.env["EXPERIMENT_A4_OPENCODE_BIN"] ?? "opencode";

export type Mode = "offline" | "host-preflight" | "location-preflight" | "live-isolated" | "live-location";

export interface CliArgs {
  mode: Mode;
  outPath: string;
  keep: boolean;
  confirmHosted: boolean;
  bin: string;
  liveTimeoutMs: number;
  isolatedXdgRoot: string | null;
  server: string | null;
  /** Reuse an existing A4 data root only; config, home, cache and state stay disposable. */
  isolatedExternalDataOnly?: boolean;
  /** Absolute local plugin file, instead of creating a temporary git package. */
  pluginPlacement?: "local" | "git";
}

function parseArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = {
    mode: "offline",
    outPath: join(tmpdir(), "self-kernel-experiment-a4-report.json"),
    keep: false,
    confirmHosted: false,
    bin: binDefault,
    liveTimeoutMs: 180_000,
    isolatedXdgRoot: null,
    server: null,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    const next = (): string => {
      const value = argv[++index];
      if (value === undefined || value.length === 0) throw new Error(`missing value for ${String(flag)}`);
      return value;
    };
    switch (flag) {
      case "--mode": {
        const value = next();
        if (value !== "offline" && value !== "host-preflight" && value !== "location-preflight" &&
          value !== "live-isolated" && value !== "live-location") {
          throw new Error("unknown A4 mode");
        }
        args.mode = value;
        break;
      }
      case "--out":
        args.outPath = resolve(next());
        break;
      case "--keep":
        args.keep = true;
        break;
      case "--confirm-hosted":
        args.confirmHosted = true;
        break;
      case "--bin":
        args.bin = next();
        break;
      case "--live-timeout-ms": {
        const value = Number(next());
        if (!Number.isFinite(value) || value < 10_000) {
          throw new Error("--live-timeout-ms must be >= 10000");
        }
        args.liveTimeoutMs = value;
        break;
      }
      case "--isolated-xdg-root": {
        const value = resolve(next());
        const temp = resolve(tmpdir());
        if (value !== temp && !value.startsWith(`${temp}/`)) {
          throw new Error("--isolated-xdg-root must remain inside the disposable system temp directory");
        }
        args.isolatedXdgRoot = value;
        break;
      }
      case "--server":
        args.server = next();
        break;
      default:
        throw new Error(`unknown flag ${String(flag)}`);
    }
  }
  if ((args.mode === "live-isolated" || args.mode === "live-location") && !args.confirmHosted) {
    throw new Error("live dispatch requires --confirm-hosted");
  }
  const locationMode = args.mode === "location-preflight" || args.mode === "live-location";
  if (locationMode && args.isolatedXdgRoot) {
    throw new Error("location mode cannot use an isolated XDG root");
  }
  if (locationMode && !args.server) {
    throw new Error("location mode requires --server with an already-running loopback OpenCode URL; A4 will not auto-start the background service");
  }
  if (!locationMode && args.server) {
    throw new Error("--server is only valid with a location mode");
  }
  if (args.server) {
    let url: URL;
    try {
      url = new URL(args.server);
    } catch {
      throw new Error("--server must be an absolute loopback HTTP URL");
    }
    if (url.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]", "::1"].includes(url.hostname)) {
      throw new Error("--server must use an http loopback host; remote server transport is outside A4");
    }
  }
  return args;
}

export interface IsolatedHost {
  kind: "isolated" | "location";
  proc: ChildProcess | null;
  url: string;
  root: string;
  workspace: string;
  xdgRoot: string;
  logPath: string;
  env: NodeJS.ProcessEnv;
  bin: string;
  setupBlockers: Array<{ code: string; message: string }>;
}

export interface HostPreflight {
  cliVersion: string;
  schema: OpenApiPinResult;
  plugin: {
    id: string;
    configuredExact: boolean;
    loaded: false;
    inventoryQueried: false;
  };
  route: {
    present: boolean;
    variantPresent: boolean;
    enabled: boolean;
    authenticated: boolean;
    matchCount: number;
  };
  session: {
    id: string | null;
    sessionReadbackMatches: boolean;
    locationReadbackMatches: boolean;
    permissionReadbackMatches: boolean;
  };
  blockers: Array<{ code: string; message: string }>;
  modelDispatched: false;
}

type Json = Record<string, unknown>;

function dataOf(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const item = value as Record<string, unknown>;
  return item["data"] && typeof item["data"] === "object"
    ? item["data"] as Record<string, unknown>
    : item;
}

function dataArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (!value || typeof value !== "object") return [];
  const data = (value as Record<string, unknown>)["data"];
  return Array.isArray(data) ? data : [];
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
        /* only JSON output lines are relevant */
      }
    }
    return last;
  }
}

async function freePort(): Promise<number> {
  return await new Promise<number>((resolvePort, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close(() => resolvePort(port));
    });
  });
}

async function waitFor<T>(check: () => Promise<T | null>, timeoutMs: number): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown = null;
  while (Date.now() < deadline) {
    try {
      const result = await check();
      if (result !== null) return result;
    } catch (error) {
      last = error;
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, 150));
  }
  throw new Error(`timed out after ${timeoutMs}ms${last ? `: ${String(last)}` : ""}`);
}

function backgroundClientEnvironment(): NodeJS.ProcessEnv {
  const env = { ...process.env } as NodeJS.ProcessEnv;
  for (const key of Object.keys(env)) {
    if (key.startsWith("OPENCODE_") || key === "GH_TOKEN" || /(?:GITHUB|COPILOT).*TOKEN/iu.test(key)) {
      delete env[key];
    }
  }
  return env;
}

function isolatedEnvironment(root: string, password: string): NodeJS.ProcessEnv {
  const env = { ...process.env } as NodeJS.ProcessEnv;
  for (const key of Object.keys(env)) {
    if (key.startsWith("OPENCODE_") || key === "GH_TOKEN" || /(?:GITHUB|COPILOT).*TOKEN/iu.test(key)) {
      delete env[key];
    }
  }
  return {
    ...env,
    HOME: join(root, "home"),
    XDG_CONFIG_HOME: join(root, "xdg", "config"),
    XDG_DATA_HOME: join(root, "xdg", "data"),
    XDG_CACHE_HOME: join(root, "xdg", "cache"),
    XDG_STATE_HOME: join(root, "xdg", "state"),
    OPENCODE_PASSWORD: password,
    OPENCODE_DISABLE_AUTOUPDATE: "1",
  };
}

async function runCli(
  bin: string,
  args: readonly string[],
  options: { cwd: string; env: NodeJS.ProcessEnv; timeoutMs?: number },
): Promise<string> {
  try {
    const { stdout } = await execFileAsync(bin, [...args], {
      cwd: options.cwd,
      env: options.env,
      timeout: options.timeoutMs ?? 60_000,
      maxBuffer: 16 * 1024 * 1024,
    });
    return stdout;
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "unknown";
    throw new Error(`OpenCode CLI failed (${code}) for ${args[0] ?? "command"}`);
  }
}

export async function api(host: IsolatedHost, operation: string, data?: unknown, params?: Record<string, string>, timeoutMs?: number): Promise<unknown> {
  const args = ["api", operation, "--server", host.url];
  for (const [key, value] of Object.entries(params ?? {})) args.push("--param", `${key}=${value}`);
  if (data !== undefined) args.push("--data", JSON.stringify(data));
  return parseLoose(await runCli(host.bin, args, { cwd: host.workspace, env: host.env, timeoutMs }));
}

async function apiOpenApi(host: IsolatedHost): Promise<unknown> {
  return parseLoose(await runCli(host.bin, [
    "api", "get", "/openapi.json", "--server", host.url,
  ], { cwd: host.workspace, env: host.env }));
}

export async function stopHost(host: IsolatedHost | null): Promise<void> {
  const proc = host?.proc;
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  await new Promise<void>((resolveStop, reject) => {
    let killTimer: ReturnType<typeof setTimeout>;
    let failTimer: ReturnType<typeof setTimeout>;
    const exited = () => { clearTimeout(killTimer); clearTimeout(failTimer); resolveStop(); };
    proc.once("exit", exited);
    killTimer = setTimeout(() => { proc.kill("SIGKILL"); }, 5_000);
    failTimer = setTimeout(() => { proc.off("exit", exited); reject(new Error("A4 host did not exit")); }, 10_000);
    if (proc.exitCode !== null || proc.signalCode !== null) { exited(); return; }
    proc.kill("SIGTERM");
  });
}

async function buildPlugin(root: string, socketPath: string, placement: "local" | "git" = "git"): Promise<{
  spec: string;
  directory: string;
  sourceDigest: string;
}> {
  const pluginDir = join(root, "plugin");
  await rm(pluginDir, { recursive: true, force: true });
  await mkdir(pluginDir, { recursive: true, mode: 0o700 });
  await writeFile(join(pluginDir, "package.json"), `${JSON.stringify({
    name: "opencode-experiment-a4-promotion",
    version: "0.0.0-a4",
    type: "module",
    main: "index.js",
    exports: "./index.js",
  }, null, 2)}\n`);
  const source = a4PluginSource(socketPath);
  await writeFile(join(pluginDir, "index.js"), source, { mode: 0o600 });
  if (placement === "local") {
    const entry = await realpath(join(pluginDir, "index.js"));
    return { spec: entry, directory: entry, sourceDigest: sha256Hex(source) };
  }
  await execFileAsync("git", ["init", "-q"], { cwd: pluginDir });
  await execFileAsync("git", ["add", "-A"], { cwd: pluginDir });
  await execFileAsync("git", [
    "-c", "user.email=a4@local", "-c", "user.name=a4", "commit", "-qm", "a4 plugin",
  ], { cwd: pluginDir });
  return {
    spec: `git+file://${pluginDir}`,
    directory: await realpath(pluginDir),
    sourceDigest: sha256Hex(source),
  };
}

function hostConfig(pluginSpec: string): string {
  return `${JSON.stringify(a4HostConfig(pluginSpec), null, 2)}\n`;
}

async function claimExternalXdgRoot(root: string): Promise<void> {
  const markerPath = join(root, ".self-kernel-a4-owned");
  const marker = "self-kernel.experiment-a4.isolated-xdg/1\n";
  await mkdir(root, { recursive: true, mode: 0o700 });
  try {
    const existing = await readFile(markerPath, "utf8");
    if (existing !== marker) throw new Error("external A4 XDG root has an invalid ownership marker");
    return;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if ((await readdir(root)).length > 0) {
    throw new Error("external --isolated-xdg-root must be empty on first use");
  }
  await writeFile(markerPath, marker, { flag: "wx", mode: 0o600 });
}

class A4HostSetupError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = "A4HostSetupError";
  }
}

export async function startHost(args: CliArgs, root: string, socketPath: string): Promise<{
  host: IsolatedHost;
  plugin: { spec: string; directory: string; sourceDigest: string };
}> {
  const versionOutput = await runCli(args.bin, ["--version"], {
    cwd: repoRoot,
    env: process.env,
  });
  const cliVersion = versionOutput.trim().replace(/^opencode\s+/iu, "").replace(/^v/u, "");
  if (cliVersion !== A4_HOST_PIN.cliVersion) {
    throw new Error(`installed OpenCode ${cliVersion || "unknown"} does not match ${A4_HOST_PIN.cliVersion}`);
  }
  if (args.mode === "live-location" || args.mode === "location-preflight") {
    const workspace = await realpath(root);
    const plugin = await buildPlugin(workspace, socketPath, args.pluginPlacement);
    const location = join(workspace, "workspace");
    await mkdir(location, { recursive: true, mode: 0o700 });
    const config = join(workspace, "opencode.jsonc");
    await writeFile(config, hostConfig(plugin.spec), { flag: "wx", mode: 0o600 });
    const host: IsolatedHost = {
      kind: "location",
      proc: null,
      url: args.server!,
      root,
      workspace: location,
      xdgRoot: root,
      logPath: join(root, "serve.log"),
      env: backgroundClientEnvironment(),
      bin: args.bin,
      setupBlockers: [],
    };
    let sources: unknown;
    try {
      sources = await api(host, "config.get", undefined, { "location[directory]": location });
    } catch {
      throw new A4HostSetupError(
        "A4_BACKGROUND_SERVICE_UNAVAILABLE",
        "the configured OpenCode background service did not answer config.get for the disposable location",
      );
    }
    const canonicalSources = await Promise.all(dataArray(sources).map(async (source) => {
      if (!source || typeof source !== "object") return source;
      const document = source as Record<string, unknown>;
      if (typeof document["path"] !== "string") return source;
      const path = await realpath(document["path"] as string).catch(() => document["path"]);
      return { ...document, path };
    }));
    const verification = inspectA4LocationConfig(
      canonicalSources,
      await realpath(config),
      plugin.spec,
    );
    host.setupBlockers.push(...verification.blockers);
    return { host, plugin };
  }
  const password = `a4-${randomBytes(18).toString("hex")}`;
  const xdgRoot = args.isolatedXdgRoot ?? root;
  if (args.isolatedExternalDataOnly) {
    if (!args.isolatedXdgRoot || await readFile(join(xdgRoot, ".self-kernel-a4-owned"), "utf8") !== "self-kernel.experiment-a4.isolated-xdg/1\n") {
      throw new A4HostSetupError("A4_EXISTING_XDG_ROOT_REQUIRED", "existing marked A4 XDG root required");
    }
  } else if (args.isolatedXdgRoot) await claimExternalXdgRoot(xdgRoot);
  const env = isolatedEnvironment(args.isolatedExternalDataOnly ? root : xdgRoot, password);
  if (args.isolatedExternalDataOnly) {
    const canonicalRoot = await realpath(xdgRoot);
    const dataRoot = await realpath(join(canonicalRoot, "xdg", "data"));
    const relativeData = relative(canonicalRoot, dataRoot);
    if (!relativeData || relativeData.startsWith("..") || resolve(dataRoot) === resolve(canonicalRoot)) {
      throw new A4HostSetupError("A4_XDG_DATA_OUTSIDE_ROOT", "A4 XDG data directory is outside its root");
    }
    env["XDG_DATA_HOME"] = dataRoot;
  }
  await mkdir(join(env["XDG_CONFIG_HOME"]!, "opencode"), { recursive: true, mode: 0o700 });
  await mkdir(env["HOME"]!, { recursive: true, mode: 0o700 });
  const plugin = await buildPlugin(root, socketPath, args.pluginPlacement);
  await writeFile(
    join(env["XDG_CONFIG_HOME"]!, "opencode", "opencode.jsonc"),
    hostConfig(plugin.spec),
    { mode: 0o600 },
  );
  const workspace = join(root, "workspace");
  await mkdir(workspace, { recursive: true, mode: 0o700 });
  const port = await freePort();
  const logPath = join(root, "serve.log");
  const out = openSync(logPath, "w", 0o600);
  let proc: ChildProcess;
  try {
    proc = spawn(args.bin, ["serve", "--hostname", "127.0.0.1", "--port", String(port)], {
      cwd: workspace, env, stdio: ["ignore", out, out], detached: false,
    });
  } finally { closeSync(out); }
  const host: IsolatedHost = {
    kind: "isolated",
    proc,
    url: `http://127.0.0.1:${port}`,
    root,
    workspace,
    xdgRoot,
    logPath,
    env,
    bin: args.bin,
    setupBlockers: [],
  };
  try {
    await waitFor(async () => {
      if (proc.exitCode !== null) throw new Error(`isolated OpenCode exited (${proc.exitCode})`);
      const info = parseLoose(await runCli(host.bin, [
        "api", "server.info", "--server", `http://127.0.0.1:${port}`,
      ], { cwd: host.workspace, env: host.env, timeoutMs: 3_000 }));
      return info ? true : null;
    }, 20_000);
  } catch (error) {
    await stopHost(host);
    throw error;
  }
  if (args.isolatedExternalDataOnly) {
    try {
      const sources = await api(host, "config.get", undefined, { "location[directory]": workspace });
      const canonicalSources = await Promise.all(dataArray(sources).map(async (source) => {
        if (!source || typeof source !== "object") return source;
        const document = source as Record<string, unknown>;
        if (typeof document["path"] !== "string") return source;
        const path = await realpath(document["path"] as string).catch(() => document["path"]);
        return { ...document, path };
      }));
      const verification = inspectA4LocationConfig(canonicalSources,
        await realpath(join(env["XDG_CONFIG_HOME"]!, "opencode", "opencode.jsonc")), plugin.spec);
      host.setupBlockers.push(...verification.blockers);
    } catch {
      host.setupBlockers.push({ code: "A4_ISOLATED_CONFIG_READBACK_FAILED", message: "isolated host config source could not be verified" });
    }
  }
  return { host, plugin };
}

function sessionCreateBody(workspace: string): Record<string, unknown> {
  return {
    title: "self-kernel experiment A4",
    agent: A4_AGENT_ID,
    location: { directory: workspace },
    model: A4_MODEL,
    permissions: [
      { action: "*", resource: "*", effect: "deny" },
      { action: A4_PERMISSION_ACTION, resource: A4_PERMISSION_RESOURCE, effect: "allow" },
    ],
  };
}

export function integrationAuthenticated(value: unknown): boolean {
  const matches = dataArray(value).filter((candidate) => candidate && typeof candidate === "object" &&
    (candidate as Record<string, unknown>)["id"] === A4_MODEL.providerID) as Array<Record<string, unknown>>;
  if (matches.length !== 1 || !Array.isArray(matches[0]?.["connections"])) return false;
  const connections = matches[0]["connections"] as unknown[];
  if (connections.length === 0) return false;
  return connections.every((connection) => {
      if (!connection || typeof connection !== "object") return false;
      const item = connection as Record<string, unknown>;
      // The pinned 2.0.31 Connection.Info union is credential or env; its
      // optional status is present only for needs_auth. Do not interpret an
      // unknown shape or an unknown/present status as authenticated.
      const recognized = item["type"] === "env" ? typeof item["name"] === "string" && item["name"].length > 0 :
        item["type"] === "credential" && typeof item["id"] === "string" && item["id"].length > 0 &&
        typeof item["label"] === "string" && ["key", "oauth", "external"].includes(String(item["method"]));
      return recognized && item["status"] === undefined;
  });
}

export async function hostPreflight(host: IsolatedHost): Promise<HostPreflight> {
  const versionOutput = await runCli(host.bin, ["--version"], { cwd: host.workspace, env: host.env });
  const cliVersion = versionOutput.trim().replace(/^opencode\s+/iu, "").replace(/^v/u, "");
  const openapi = await waitFor(async () => await apiOpenApi(host), 10_000);
  const schema = inspectPinnedOpenApi(openapi);
  const route = inspectA4RouteInventory(await api(
    host,
    "model.list",
    undefined,
    { "location[directory]": host.workspace },
  ));
  const authenticated = integrationAuthenticated(await api(host, "integration.list"));
  const blockers: HostPreflight["blockers"] = [...host.setupBlockers];
  if (route.matchCount === 0) blockers.push({
    code: "A4_MODEL_ROUTE_UNAVAILABLE",
    message: "the host's location-scoped model inventory does not contain github-copilot/mai-code-2",
  });
  if (route.matchCount > 1) blockers.push({
    code: "A4_MODEL_ROUTE_AMBIGUOUS",
    message: "the host model inventory contains more than one exact github-copilot/mai-code-2 entry",
  });
  if (route.present && !route.enabled) blockers.push({
    code: "A4_MODEL_ROUTE_DISABLED",
    message: "the exact github-copilot/mai-code-2 route is disabled",
  });
  if (route.present && !route.variantPresent) blockers.push({
    code: "A4_MODEL_VARIANT_UNAVAILABLE",
    message: "the exact route does not advertise variant max in the host model inventory",
  });
  if (!authenticated) blockers.push({
    code: "A4_PROVIDER_AUTH_UNAVAILABLE",
    message: "the selected host has no authenticated GitHub Copilot connection; credentials are not copied by A4",
  });

  if (blockers.length > 0) {
    return {
      cliVersion,
      schema,
      plugin: {
        id: A4_PLUGIN_ID,
        configuredExact: host.setupBlockers.length === 0,
        loaded: false,
        inventoryQueried: false,
      },
      route: { ...route, authenticated },
      session: {
        id: null,
        sessionReadbackMatches: false,
        locationReadbackMatches: false,
        permissionReadbackMatches: false,
      },
      blockers,
      modelDispatched: false,
    };
  }

  let sessionID: string | null = null;
  let readback: unknown = null;
  try {
    const created = dataOf(await api(host, "session.create", sessionCreateBody(host.workspace)));
    sessionID = typeof created?.["id"] === "string" ? created["id"] as string : null;
    if (!sessionID) {
      blockers.push({
        code: "A4_SESSION_CREATE_ID_MISSING",
        message: "session.create returned no session id",
      });
    }
  } catch {
    blockers.push({
      code: "A4_SESSION_CREATE_FAILED",
      message: "session.create failed before any prompt was sent",
    });
  }
  if (!sessionID) {
    return {
      cliVersion,
      schema,
      plugin: {
        id: A4_PLUGIN_ID,
        configuredExact: true,
        loaded: false,
        inventoryQueried: false,
      },
      route: { ...route, authenticated },
      session: {
        id: null,
        sessionReadbackMatches: false,
        locationReadbackMatches: false,
        permissionReadbackMatches: false,
      },
      blockers,
      modelDispatched: false,
    };
  }

  try {
    readback = await api(host, "session.get", undefined, { sessionID });
  } catch {
    blockers.push({
      code: "A4_SESSION_READBACK_FAILED",
      message: "session.get failed before any prompt was sent",
    });
  }
  const sessionData = dataOf(readback);
  const storedLocation = sessionData?.["location"] && typeof sessionData["location"] === "object"
    ? (sessionData["location"] as Record<string, unknown>)["directory"]
    : null;
  const expectedWorkspace = await realpath(host.workspace);
  const locationReadbackMatches = typeof storedLocation === "string" &&
    await realpath(storedLocation).then((value) => value === expectedWorkspace).catch(() => false);
  const sessionReadbackMatches = exactModelRef(sessionData?.["model"]);
  const permissionReadbackMatches = hasExactA4Permissions(readback);
  if (!sessionReadbackMatches) blockers.push({
    code: "A4_SESSION_MODEL_READBACK_MISMATCH",
    message: "session.get did not retain the exact github-copilot/mai-code-2 variant=max Model.Ref",
  });
  if (!locationReadbackMatches) blockers.push({
    code: "A4_SESSION_LOCATION_READBACK_MISMATCH",
    message: "session.get did not retain the disposable A4 workspace location",
  });
  if (!permissionReadbackMatches) blockers.push({
    code: "A4_SESSION_PERMISSION_READBACK_MISMATCH",
    message: "session.get did not retain exactly deny-all plus the one custom action allow rule",
  });
  return {
    cliVersion,
    schema,
    plugin: {
      id: A4_PLUGIN_ID,
      configuredExact: true,
      loaded: false,
      inventoryQueried: false,
    },
    route: { ...route, authenticated },
    session: {
      id: sessionID,
      sessionReadbackMatches,
      locationReadbackMatches,
      permissionReadbackMatches,
    },
    blockers,
    modelDispatched: false,
  };
}

function strictJsonInputMatches(value: Record<string, unknown> | null): boolean {
  return value !== null && Object.keys(value).length === 1 && value["operation"] === A4_OPERATION;
}

export async function settleLiveContext(
  host: IsolatedHost,
  sessionID: string,
  timeoutMs: number,
): Promise<unknown[]> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const response = await api(host, "session.context", undefined, { sessionID });
    const entries = dataArray(response);
    if (terminalIdle(entries)) return entries;
    await new Promise((resolveWait) => setTimeout(resolveWait, 500));
  }
  throw new Error("A4 live session did not reach a terminal idle record");
}

async function offlineReport(root: string): Promise<Json> {
  const controller = new A4PromotionController(root);
  let gateway: Awaited<ReturnType<typeof startA4Gateway>> | null = null;
  try {
    await controller.prepare();
    const sessionID = "offline-a4-session-fixture";
    controller.bindHostSession({ sessionID, agent: A4_AGENT_ID, workspace: controller.workspaceDir });
    const socketPath = join(root, "a.sock");
    gateway = await startA4Gateway(controller, socketPath);
    const request: A4PromotionRequest = {
      schemaVersion: A4_REQUEST_SCHEMA,
      requestID: "offline_call_0001",
      sessionID,
      messageID: "offline_message_0001",
      agent: A4_AGENT_ID,
      protocol: A4_PROTOCOL,
      input: { operation: "promote" },
    };
    const first = parsePromotionReply(await sendSocket(socketPath, request));
    const replay = parsePromotionReply(await sendSocket(socketPath, request));
    const outOfScope = parsePromotionReply(await sendSocket(socketPath, {
      ...request,
      requestID: "offline_call_0002",
      messageID: "offline_message_0002",
    }));
    const summary = controller.summary();
    const ok = first.ok && first.result?.outcome === "applied" &&
      replay.ok && replay.result?.outcome === "already_applied" &&
      !outOfScope.ok && outOfScope.code === "A4_PROMOTION_SCOPE_ALREADY_APPLIED" &&
      summary.promotion.transitionPresent && summary.promotion.applicationCount === 1;
    return {
      mode: "offline",
      ok,
      proofClass: "offline-fixture-only",
      installedHostProof: false,
      modelDispatched: false,
      operation: {
        owner: "A4 adapter",
        name: A4_TOOL_NAME,
        action: A4_PERMISSION_ACTION,
        requestSchema: A4_REQUEST_SCHEMA,
        replySchema: A4_REPLY_SCHEMA,
      },
      controller: summary,
      transport: {
        kind: "private-unix-socket-fixture",
        requests: controller.gatewayRecords(),
        hostPluginInvoked: false,
      },
      claimBoundary: [
        "This mode proves the deterministic review workflow, restart persistence, edit invalidation and one durable adapter-scoped kernel transition only.",
        "The reviewer is a real persisted ES256 identity, but its approve/reject sequence is scripted fixture control rather than model judgment.",
        "It does not load OpenCode, execute a plugin custom tool, dispatch a model, or prove installed-host enforcement.",
      ],
    };
  } finally {
    await gateway?.close();
    await controller.close();
  }
}

async function sendSocket(socketPath: string, value: unknown): Promise<unknown> {
  const { createConnection } = await import("node:net");
  return await new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    let text = "";
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("offline A4 gateway timeout"));
    }, 3_000);
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(`${JSON.stringify(value)}\n`));
    socket.on("data", (chunk: string) => {
      text += chunk;
      const boundary = text.indexOf("\n");
      if (boundary < 0) return;
      clearTimeout(timer);
      try {
        resolve(JSON.parse(text.slice(0, boundary)));
      } catch (error) {
        reject(error);
      } finally {
        socket.destroy();
      }
    });
    socket.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

async function hostReport(args: CliArgs, root: string): Promise<Json> {
  const socketPath = join(root, "a.sock");
  let started: Awaited<ReturnType<typeof startHost>>;
  try {
    started = await startHost(args, root, socketPath);
  } catch (error) {
    if (error instanceof A4HostSetupError &&
        (args.mode === "location-preflight" || args.mode === "live-location")) {
      return {
        mode: args.mode,
        ok: false,
        proofClass: "installed-host-blocked-before-location-preflight",
        modelDispatched: false,
        liveProof: false,
        installedHost: {
          cliVersionPin: A4_HOST_PIN.cliVersion,
          isolated: false,
          transportScope: "disposable location on configured background server",
          openapi: null,
          pluginLoaded: false,
          pluginConfiguredExact: false,
        },
        model: {
          required: A4_MODEL,
          routePresent: false,
          variantPresent: false,
          authenticated: false,
          fallbackAllowed: false,
        },
        blockers: [{ code: error.code, message: error.message }],
        proof: {
          installedPluginLoaded: false,
          installedCustomToolExecuted: false,
          exactModelReadBack: false,
          durablePromotionApplied: false,
        },
        claimBoundary: [
          "No model prompt was sent and no credential was copied.",
          "The configured background service was unavailable to answer the location-scoped config/read-only preflight.",
        ],
      };
    }
    throw error;
  }
  const { host, plugin } = started;
  const controller = new A4PromotionController(root);
  let gateway: Awaited<ReturnType<typeof startA4Gateway>> | null = null;
  let backgroundSessionID: string | null = null;
  try {
    const preflight = await hostPreflight(host);
    if (host.kind === "location") backgroundSessionID = preflight.session.id;
    await controller.prepare();
    const schemaPinned = preflight.schema.digestMatches;
    const base = {
      mode: args.mode,
      installedHost: {
        cliVersion: preflight.cliVersion,
        cliVersionPin: A4_HOST_PIN.cliVersion,
        isolated: host.kind === "isolated",
        transportScope: host.kind === "location" ? "disposable location on explicit loopback background server" : "isolated server and XDG",
        directory: "<temp>/workspace",
        xdgIsolated: host.kind === "isolated",
        xdgRoot: host.kind === "location" ? null : args.isolatedXdgRoot ? "<operator-isolated-xdg>" : "<temp>/xdg",
        openapi: preflight.schema,
        pluginConfiguredExact: preflight.plugin.configuredExact,
        pluginLoaded: false,
        pluginInventoryQueriedBeforeModel: false,
        pluginSourceSha256: plugin.sourceDigest,
      },
      model: {
        required: A4_MODEL,
        routePresent: preflight.route.present,
        variantPresent: preflight.route.variantPresent,
        routeEnabled: preflight.route.enabled,
        routeMatchCount: preflight.route.matchCount,
        authenticated: preflight.route.authenticated,
        fallbackAllowed: false,
        sessionReadbackMatches: preflight.session.sessionReadbackMatches,
        locationReadbackMatches: preflight.session.locationReadbackMatches,
      },
      transport: {
        pluginId: A4_PLUGIN_ID,
        pluginLoader: "installed host git+file package",
        customTool: A4_TOOL_NAME,
        permissionAction: A4_PERMISSION_ACTION,
        permissionResource: A4_PERMISSION_RESOURCE,
        requestSchema: A4_REQUEST_SCHEMA,
        replySchema: A4_REPLY_SCHEMA,
        inputSchema: A4_TOOL_INPUT_SCHEMA,
        outputSchema: A4_TOOL_OUTPUT_SCHEMA,
        directToolInvocationOperation: null,
        preflightPluginLoadClaimed: false,
        gateway: "private Unix-socket NDJSON; no shell or filesystem command in the plugin",
      },
      controller: controller.summary(),
      blockers: preflight.blockers,
      proof: {
        installedPluginLoaded: false,
        installedCustomToolExecuted: false,
        exactModelReadBack: false,
        durablePromotionApplied: false,
      },
    } satisfies Json;

    if (args.mode === "host-preflight" || args.mode === "location-preflight") {
      return {
        ...base,
        ok: schemaPinned && preflight.blockers.length === 0 &&
          preflight.plugin.configuredExact &&
          preflight.route.present && preflight.route.variantPresent && preflight.route.enabled &&
          preflight.route.authenticated &&
          preflight.session.sessionReadbackMatches &&
          preflight.session.locationReadbackMatches && preflight.session.permissionReadbackMatches,
        proofClass: preflight.blockers.length === 0
          ? "installed-host-schema-config-route-and-session-preflight"
          : "installed-host-blocked-during-preflight",
        modelDispatched: false,
        claimBoundary: [
          "Preflight verifies only the pinned OpenAPI, exact disposable plugin/permission config, host-owned model inventory, connection status, and session.create/session.get read-back. No model prompt is sent.",
          "plugin.list is deliberately not queried before a model step, and pluginLoaded remains false. Config discovery is not a plugin load proof.",
          "The offline controller summary is separate and is not installed-host proof.",
          "OpenCode 2.0.31 exposes no direct custom-tool invocation endpoint, so model-independent host execution cannot be claimed here.",
        ],
      };
    }

    const hostBlocker = preflight.blockers[0];
    if (hostBlocker || !preflight.plugin.configuredExact ||
        !preflight.session.sessionReadbackMatches ||
        !preflight.session.locationReadbackMatches || !preflight.session.permissionReadbackMatches) {
      return {
        ...base,
        ok: false,
        proofClass: "installed-host-blocked-before-model-dispatch",
        modelDispatched: false,
        liveProof: false,
        claimBoundary: [
          "The hosted run stopped before session.prompt because the exact route, variant, host authentication, session permissions, disposable plugin config, or pinned schema did not preflight.",
          "No prompt, fallback model, credential copy, or simulated tool result was used.",
        ],
      };
    }

    const sessionID = preflight.session.id!;
    const binding: A4HostBinding = { sessionID, agent: A4_AGENT_ID, workspace: controller.workspaceDir };
    controller.bindHostSession(binding);
    gateway = await startA4Gateway(controller, socketPath);
    try {
      await api(host, "session.prompt", {
        text: `Call ${A4_TOOL_NAME} exactly once with exactly {"operation":"promote"}. Do not call any other tool. After its completed result, reply only A4_PROMOTION_COMPLETE.`,
      }, { sessionID });
      const entries = await settleLiveContext(host, sessionID, args.liveTimeoutMs);
    const postPluginInspection = inspectA4PluginInventory(
      await api(host, "plugin.list", undefined, { "location[directory]": host.workspace }),
      plugin.spec,
      plugin.directory,
    );
    const allTools = a4ToolObservations(entries);
    const tools = allTools.filter((observation) => observation.name === A4_TOOL_NAME);
    const models = assistantModels(entries);
    const controllerAfter = controller.summary();
    const gatewayRecords = controller.gatewayRecords();
    const [tool] = tools;
    const modelExact = models.length > 0 && models.every((model) => exactModelRef(model));
    const toolExact = tool !== undefined && allTools.length === 1 && tools.length === 1 &&
      tool.status === "completed" && tool.executed === true && strictJsonInputMatches(tool.input) &&
      exactModelRef(tool.model) && tool.id !== null && tool.messageID !== null;
    const hostRequestBound = gatewayRecords.length >= 1 && tool !== undefined &&
      gatewayRecords.filter((entry) => entry.outcome === "applied").length === 1 &&
      gatewayRecords.some((entry) => entry.requestIDSha256 === sha256Hex(tool.id ?? "") &&
        entry.messageIDSha256 === sha256Hex(tool.messageID ?? ""));
    const installedPluginLoaded = postPluginInspection.exact && toolExact && hostRequestBound;
    const liveProof = installedPluginLoaded && terminalIdle(entries)?.outcome === "succeeded" &&
      modelExact && toolExact && hostRequestBound &&
      controllerAfter.promotion.outcome === "applied" &&
      controllerAfter.promotion.transitionPresent &&
      controllerAfter.promotion.applicationCount === 1;
    return {
      ...base,
      installedHost: {
        ...base.installedHost,
        pluginLoaded: installedPluginLoaded,
        pluginInventory: postPluginInspection,
      },
      blockers: [],
      ok: liveProof,
      proofClass: liveProof
        ? "installed-host-custom-tool-durable-promotion"
        : "installed-host-run-incomplete-or-contradictory",
      modelDispatched: true,
      liveProof,
      session: {
        modelReferences: models,
        allAssistantModelsExact: modelExact,
        idle: terminalIdle(entries),
        toolCount: allTools.length,
        a4ToolCount: tools.length,
        a4ToolStatus: tool?.status ?? null,
        a4ToolExecuted: tool?.executed ?? null,
      },
      gateway: { records: gatewayRecords, hostRequestBound },
      controller: controllerAfter,
      proof: {
        installedPluginLoaded,
        installedCustomToolExecuted: installedPluginLoaded,
        exactModelReadBack: modelExact,
        durablePromotionApplied: controllerAfter.promotion.transitionPresent &&
          controllerAfter.promotion.outcome === "applied",
      },
      claimBoundary: [
        "Only this exact github-copilot/mai-code-2 variant=max route was admitted; every host assistant-model record was re-read and had to match. No fallback is implemented.",
        "The installed host custom tool request is bound to the plugin's session, message and call identities and to one durable kernel transition.",
        "The reviewer decision is deterministic fixture control, not model judgment; the worker's model does not issue or sign the approval.",
        "The protected effect is the kernel's durable approved->advanced transition. No shell command, arbitrary path, arbitrary file content or real repository file is exposed to the model.",
      ],
    };
    } catch (error) {
      const controllerAfter = controller.summary();
      return {
        ...base,
        ok: false,
        proofClass: "installed-host-live-transport-or-settlement-failure",
        modelDispatched: true,
        liveProof: false,
        blockers: [{
          code: "A4_LIVE_TRANSPORT_OR_SETTLEMENT_FAILED",
          message: error instanceof Error ? "hosted prompt or settlement failed without a complete context proof" : "unknown hosted failure",
        }],
        gateway: { records: controller.gatewayRecords(), hostRequestBound: false },
        controller: controllerAfter,
        proof: {
          installedPluginLoaded: false,
          installedCustomToolExecuted: false,
          exactModelReadBack: false,
          durablePromotionApplied: controllerAfter.promotion.transitionPresent,
        },
        claimBoundary: [
          "session.prompt or settlement was attempted on the exact pinned route, but no complete installed-host proof was available.",
          "Any durable transition, if present, is recorded separately and must not be promoted into a host execution claim without the exact tool and model bindings.",
        ],
      };
    }
  } finally {
    await gateway?.close();
    await controller.close();
    if (backgroundSessionID) {
      await api(host, "session.remove", undefined, { sessionID: backgroundSessionID }).catch(() => undefined);
    }
    await stopHost(host);
  }
}

function exactCommands(): Json {
  return {
    offline: "npx tsx scripts/experiment-a4.ts --mode offline --out <report.json>",
    installedPreflight: "npx tsx scripts/experiment-a4.ts --mode host-preflight --isolated-xdg-root <temp>/a4-host --out <report.json>",
    liveIsolated: "npx tsx scripts/experiment-a4.ts --mode live-isolated --isolated-xdg-root <temp>/a4-host --confirm-hosted --out <report.json>",
    locationPreflight: "npx tsx scripts/experiment-a4.ts --mode location-preflight --server http://127.0.0.1:<port> --out <report.json>",
    liveLocation: "npx tsx scripts/experiment-a4.ts --mode live-location --server http://127.0.0.1:<port> --confirm-hosted --out <report.json>",
    isolatedAuthPrerequisite: "env HOME=<temp>/a4-host/home XDG_CONFIG_HOME=<temp>/a4-host/xdg/config XDG_DATA_HOME=<temp>/a4-host/xdg/data XDG_CACHE_HOME=<temp>/a4-host/xdg/cache XDG_STATE_HOME=<temp>/a4-host/xdg/state opencode auth login github-copilot --standalone",
  };
}

async function makeWritable(directory: string): Promise<void> {
  await chmod(directory, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) await makeWritable(join(directory, entry.name));
  }
}

function redact(value: unknown, root: string): unknown {
  const home = process.env["HOME"] ?? "";
  const replace = (text: string): string => text
    .split(root).join("<temp>")
    .split(repoRoot).join("<checkout>")
    .split(tmpdir()).join("<temp-root>")
    .split(home).join("<home>");
  if (typeof value === "string") return replace(value);
  if (Array.isArray(value)) return value.map((entry) => redact(entry, root));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Json).map(([key, entry]) => [key, redact(entry, root)]));
  }
  return value;
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const startedAt = new Date().toISOString();
  const root = await mkdtemp(join(tmpdir(), "self-kernel-a4-"));
  const digestBefore = await sourceDigest(repoRoot);
  const revision = await execFileAsync("git", ["-C", repoRoot, "rev-parse", "HEAD"])
    .then(({ stdout }) => stdout.trim())
    .catch(() => "unavailable");
  let body: Json;
  try {
    body = args.mode === "offline"
      ? await offlineReport(root)
      : await hostReport(args, root);
  } finally {
    if (!args.keep) {
      await makeWritable(root).catch(() => undefined);
      await rm(root, { recursive: true, force: true });
    }
  }
  const digestAfter = await sourceDigest(repoRoot);
  const report = redact({
    schemaVersion: "self-kernel.experiment-a4.report/1",
    experiment: "A4",
    startedAt,
    recordedAt: new Date().toISOString(),
    source: { digest: digestBefore, unchangedDuringRun: digestAfter === digestBefore, revision },
    environment: { node: process.version, platform: process.platform, arch: process.arch },
    hostApiPin: A4_HOST_PIN,
    pluginApiPin: A4_PLUGIN_API_PIN,
    requiredModel: A4_MODEL,
    ...body,
    credentials: {
      copied: false,
      sourceOrReportMayContainCredentials: false,
      isolatedHostSharesGlobalCredentials: false,
      locationModeUsesExistingBackgroundServiceAuth:
        args.mode === "location-preflight" || args.mode === "live-location",
      prerequisite: "Isolated modes require interactive github-copilot auth inside the same disposable XDG root; no auth export/import is used. Location modes require an already authenticated configured background service and inspect only route/connection status. They never read, export, or write credential material into the disposable location.",
    },
    backgroundLocationOption: {
      implemented: true,
      secretCopy: false,
      configDelta: "one disposable root opencode.jsonc using V2 plugins plus exactly two A4 permission rules",
      preconditions: [
        "operator supplies an already-running --server loopback URL; A4 never auto-discovers or starts the service",
        "config.get must discover that exact disposable document",
        "no other inherited config source may contribute a plugin",
        "model.list must expose exactly one enabled github-copilot/mai-code-2 with variant max",
        "integration.list must show an authenticated connection",
      ],
      cleanup: "location-mode sessions are removed from the background service; the disposable config/plugin/workspace is deleted after the run",
    },
    commands: exactCommands(),
  }, root) as Json;
  const text = `${JSON.stringify(report, null, 2)}\n`;
  await mkdir(dirname(args.outPath), { recursive: true });
  await writeFile(args.outPath, text, { mode: 0o600 });
  process.stdout.write(text);
  if (report["ok"] !== true || report["source"] &&
      (report["source"] as Json)["unchangedDuringRun"] !== true) {
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => {
    process.stderr.write(`experiment-a4 failed: ${String((error as Error)?.stack ?? error)}\n`);
    process.exitCode = 1;
  });
}
