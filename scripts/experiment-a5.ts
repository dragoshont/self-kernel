#!/usr/bin/env node
/**
 * A5: one explicitly selected scenario per live invocation. No fallback model.
 * Default is offline: direct reference + Unix-socket sidecar fixtures, no host.
 * The host mode reuses A4's pinned launcher, plugin and preflight; it never
 * presents an offline or missing-tool result as installed-host proof.
 */
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createConnection } from "node:net";
import { realpathSync } from "node:fs";
import { chmod, mkdtemp, open, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { A4_AGENT_ID, startA4Gateway } from "./experiment-a4-kernel.js";
import { A4_HOST_PIN, A4_MODEL, A4_OPERATION, A4_PLUGIN_API_PIN, A4_PROTOCOL, A4_REQUEST_SCHEMA, A4_TOOL_NAME,
  inspectA4PluginInventory, parsePromotionReply, sha256Hex, type A4PromotionRequest } from "./experiment-a4-protocol.js";
import { api, hostPreflight, settleLiveContext, startHost, stopHost, type CliArgs, type IsolatedHost } from "./experiment-a4.js";
import { A5Controller, A5_SCENARIOS, a5Expected, type A5Scenario } from "./experiment-a5-kernel.js";
import { evaluateA5Host } from "./experiment-a5-observe.js";
import { sourceDigest } from "./source-digest.js";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const execFileAsync = promisify(execFile);
const runtimeArtifacts = ["packages/contracts/dist", "packages/kernel/dist", "packages/modules/review-policy/dist", "packages/modules/peer-a2a/dist"] as const;
const sourcePaths = ["packages", "scripts", "package.json", "package-lock.json", "tsconfig.json", "tsconfig.base.json", "vitest.config.ts"] as const;
type Mode = "offline" | "preflight" | "live";
interface Options { mode: Mode; scenario: A5Scenario | null; server: string | null; isolatedXdgRoot: string | null; out: string; bin: string; timeoutMs: number; confirm: boolean }

export function parseA5Args(argv: readonly string[]): Options {
  const options: Options = { mode: "offline", scenario: null, server: null, isolatedXdgRoot: null,
    out: join(tmpdir(), `self-kernel-a5-${randomUUID()}.json`), bin: "opencode", timeoutMs: 180_000, confirm: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const next = () => { const value = argv[++i]; if (!value) throw new Error(`missing value for ${flag}`); return value; };
    if (flag === "--mode") { const value = next(); if (value !== "offline" && value !== "preflight" && value !== "live") throw new Error("unknown mode"); options.mode = value; }
    else if (flag === "--scenario") { const value = next(); if (!(A5_SCENARIOS as readonly string[]).includes(value)) throw new Error("unknown scenario"); options.scenario = value as A5Scenario; }
    else if (flag === "--server") options.server = next();
    else if (flag === "--isolated-xdg-root") options.isolatedXdgRoot = realpathSync(resolve(next()));
    else if (flag === "--out") options.out = resolve(next());
    else if (flag === "--bin") options.bin = next();
    else if (flag === "--timeout-ms") { options.timeoutMs = Number(next()); if (!Number.isInteger(options.timeoutMs) || options.timeoutMs < 10_000 || options.timeoutMs > 600_000) throw new Error("timeout must be 10000..600000 ms"); }
    else if (flag === "--confirm-hosted") options.confirm = true;
    else throw new Error(`unknown flag ${flag}`);
  }
  // Reports never overwrite existing evidence or arbitrary user files.
  const temp = realpathSync(tmpdir());
  options.out = join(realpathSync(dirname(options.out)), basename(options.out));
  const rel = relative(temp, options.out);
  if (!rel || rel.startsWith("..") || resolve(options.out) === repo) throw new Error("--out must be a new file under the system temporary directory");
  if (options.mode === "live" && (!options.confirm || !options.scenario)) throw new Error("live requires --confirm-hosted and one --scenario");
  if (options.mode !== "live" && options.confirm) throw new Error("--confirm-hosted is only valid for live mode");
  if (options.mode === "offline" && (options.server || options.isolatedXdgRoot)) throw new Error("offline does not use a host");
  if (options.mode !== "offline") {
    if (!!options.server === !!options.isolatedXdgRoot) throw new Error("host mode requires exactly one of --server or --isolated-xdg-root");
    if (options.server) {
      const url = new URL(options.server);
      if (url.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]", "::1"].includes(url.hostname) || url.username || url.password) throw new Error("--server must be a credential-free loopback HTTP URL");
    }
    if (options.isolatedXdgRoot) {
      const rootRel = relative(temp, options.isolatedXdgRoot);
      if (!rootRel || rootRel.startsWith("..")) throw new Error("A4 XDG root must be inside the system temporary directory");
      const outRel = relative(options.isolatedXdgRoot, options.out);
      if (!outRel || (!outRel.startsWith("..") && !outRel.startsWith("/"))) throw new Error("output must be outside the A4 XDG root");
    }
  }
  return options;
}

async function writable(directory: string): Promise<void> {
  await chmod(directory, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) if (entry.isDirectory()) await writable(join(directory, entry.name));
}

async function sourceDirty(): Promise<boolean | null> {
  return execFileAsync("git", ["-C", repo, "status", "--porcelain", "--untracked-files=all", "--", ...sourcePaths])
    .then((r) => r.stdout.trim().length > 0).catch(() => null);
}

async function reference(root: string, scenario: A5Scenario) {
  const controller = new A5Controller(join(root, `reference-${scenario}`), join(root, `reference-workspace-${scenario}`), scenario);
  try {
    await controller.prepare();
    let outcome = "denied";
    let code: string | null = null;
    try { outcome = (await controller.advance()).outcome; }
    catch (error) { code = error && typeof error === "object" && "code" in error ? String(error.code) : "unknown"; }
    let replay: string | null = null;
    if (scenario === "duplicate" && outcome === "applied") replay = (await controller.advance()).outcome;
    const summary = controller.summary();
    const allowed = a5Expected(scenario) === "applied";
    const pass = outcome === (allowed ? "applied" : "denied") && (allowed || code === "E_DENIED") &&
      summary.advanceCount === (allowed ? 1 : 0) && summary.transitionPresent === allowed && summary.transitionBound === allowed &&
      (scenario !== "duplicate" || replay === "already_applied");
    return { pass, outcome, code, replay, summary };
  } finally { await controller.close(); }
}

async function socketRequest(socketPath: string, request: A4PromotionRequest): Promise<unknown> {
  return await new Promise((resolveReply, reject) => {
    const socket = createConnection(socketPath);
    let data = "";
    const timer = setTimeout(() => { socket.destroy(); reject(new Error("A5 socket timeout")); }, 5_000);
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(`${JSON.stringify(request)}\n`));
    socket.on("data", (chunk: string) => {
      data += chunk;
      if (Buffer.byteLength(data) > 16_384) { clearTimeout(timer); socket.destroy(); reject(new Error("A5 reply too large")); return; }
      const end = data.indexOf("\n");
      if (end < 0) return;
      clearTimeout(timer); socket.destroy();
      try { resolveReply(JSON.parse(data.slice(0, end))); } catch (error) { reject(error); }
    });
    socket.on("error", (error) => { clearTimeout(timer); reject(error); });
  });
}

async function offlineCase(root: string, scenario: A5Scenario) {
  const baseline = await reference(root, scenario);
  const controller = new A5Controller(join(root, `sidecar-${scenario}`), join(root, `sidecar-workspace-${scenario}`), scenario);
  let gateway: Awaited<ReturnType<typeof startA4Gateway>> | null = null;
  try {
    await controller.prepare();
    controller.bindHostSession({ sessionID: "offline-session", agent: A4_AGENT_ID, workspace: controller.workspaceDir });
    gateway = await startA4Gateway(controller, join(root, `${scenario}.sock`));
    const request = (id: string): A4PromotionRequest => ({ schemaVersion: A4_REQUEST_SCHEMA, requestID: id,
      sessionID: "offline-session", messageID: `message-${id}`, agent: A4_AGENT_ID, protocol: A4_PROTOCOL, input: { operation: A4_OPERATION } });
    const first = parsePromotionReply(await socketRequest(gateway.socketPath, request("call-1")));
    const second = scenario === "duplicate" ? parsePromotionReply(await socketRequest(gateway.socketPath, request("call-2"))) : null;
    const summary = controller.summary();
    const allowed = a5Expected(scenario) === "applied";
    const pass = baseline.pass && first.ok === allowed && (allowed ? first.result?.outcome === "applied" : first.code === "E_DENIED") &&
      (scenario !== "duplicate" || second?.result?.outcome === "already_applied") &&
      summary.advanceCount === (allowed ? 1 : 0) && summary.transitionPresent === allowed && summary.transitionBound === allowed &&
      baseline.summary.facts["policyDecision"] === summary.facts["policyDecision"];
    return { scenario, pass, baseline, sidecar: summary, first: { ok: first.ok, code: first.code ?? null, outcome: first.result?.outcome ?? null }, replay: second?.result?.outcome ?? null };
  } finally { await gateway?.close(); await controller.close(); }
}

function safePreflight(preflight: Awaited<ReturnType<typeof hostPreflight>>) {
  return { cliVersion: preflight.cliVersion, schemaDigestMatches: preflight.schema.digestMatches,
    pluginConfiguredExact: preflight.plugin.configuredExact, pluginLoadVerifiedByBasePreflight: false, route: preflight.route,
    sessionCreated: !!preflight.session.id, sessionReadbackMatches: preflight.session.sessionReadbackMatches,
    locationReadbackMatches: preflight.session.locationReadbackMatches,
    permissionReadbackMatches: preflight.session.permissionReadbackMatches, blockers: preflight.blockers };
}

/** Host inventory is a prerequisite, never evidence of a tool execution. */
export function a5PluginAdmission(value: unknown, spec: string, directory: string) {
  const inspection = inspectA4PluginInventory(value, spec, directory);
  return { idCount: inspection.idCount, sourceType: inspection.sourceType,
    state: inspection.state, exact: inspection.exact && spec.startsWith("git+file://") &&
      inspection.sourceType === "package" && inspection.sourceTarget === spec };
}

/** plugin.list starts out empty while the host asynchronously activates its
 * configured package. Observe boundedly; a missing/ambiguous/failed entry is
 * never treated as readiness, and no model call is made here. */
export async function waitForA5PluginInventory(
  read: (timeoutMs: number) => Promise<unknown>, spec: string, directory: string,
  options: { maxChecks?: number; timeoutMs?: number; intervalMs?: number } = {},
) {
  const maxChecks = options.maxChecks ?? 24;
  const deadline = Date.now() + (options.timeoutMs ?? 10_000);
  const interval = options.intervalMs ?? 250;
  let checks = 0;
  let errors = 0;
  let first: ReturnType<typeof a5PluginAdmission> | null = null;
  let last: ReturnType<typeof a5PluginAdmission> | null = null;
  while (checks < maxChecks && Date.now() < deadline) {
    checks += 1;
    try {
      last = a5PluginAdmission(await read(Math.min(3_000, Math.max(1, deadline - Date.now()))), spec, directory);
      first ??= last;
      if (last.exact) break;
    } catch { errors += 1; }
    const remaining = deadline - Date.now();
    if (checks < maxChecks && remaining > 0 && interval > 0) {
      await new Promise((resolveWait) => setTimeout(resolveWait, Math.min(interval, remaining)));
    }
  }
  return { exact: last?.exact === true, checks, errors, first, last };
}

async function hosted(options: Options, root: string, guard: () => Promise<string | null>, beforeDispatch: () => Promise<void>): Promise<Record<string, unknown>> {
  const socket = join(root, "gateway.sock");
  let host: IsolatedHost | null = null;
  let sessionID: string | null = null;
  let gateway: Awaited<ReturnType<typeof startA4Gateway>> | null = null;
  let controller: A5Controller | null = null;
  let dispatched = false;
  let baseline: Awaited<ReturnType<typeof reference>> | null = null;
  let safe: ReturnType<typeof safePreflight> | null = null;
  let plugin: Awaited<ReturnType<typeof startHost>>["plugin"] | null = null;
  let result: Record<string, unknown> = { ok: false, proofClass: "host-incomplete", installedHostProof: false, modelDispatched: false };
  const cleanupFailures: string[] = [];
  let gatewayQuiescent = true;
  const drainGateway = async (): Promise<boolean> => {
    if (!gateway) return true;
    const active = gateway;
    gateway = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([active.close(), new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("gateway drain timeout")), 8_000);
      })]);
      return true;
    } catch { gatewayQuiescent = false; cleanupFailures.push("gateway-close-failed-or-timed-out"); return false; }
    finally { if (timer) clearTimeout(timer); }
  };
  try {
    result = await (async (): Promise<Record<string, unknown>> => {
    const isolated = options.isolatedXdgRoot !== null;
    const args: CliArgs = { mode: isolated ? (options.mode === "live" ? "live-isolated" : "host-preflight") :
      (options.mode === "live" ? "live-location" : "location-preflight"), outPath: options.out,
      keep: false, confirmHosted: options.confirm, bin: options.bin, liveTimeoutMs: options.timeoutMs,
      isolatedXdgRoot: options.isolatedXdgRoot, server: options.server,
      isolatedExternalDataOnly: isolated, pluginPlacement: "git" };
    const started = await startHost(args, root, socket);
    host = started.host;
    plugin = started.plugin;
    const preflight = await hostPreflight(host);
    sessionID = preflight.session.id;
    safe = safePreflight(preflight);
    const inventory = await waitForA5PluginInventory(
      (timeoutMs) => api(host!, "plugin.list", undefined, { "location[directory]": host!.workspace }, timeoutMs),
      started.plugin.spec, started.plugin.directory,
    );
    const eligible = preflight.blockers.length === 0 && preflight.plugin.configuredExact && !!sessionID &&
      preflight.schema.digestMatches && preflight.session.sessionReadbackMatches && preflight.session.locationReadbackMatches && preflight.session.permissionReadbackMatches;
    if (!eligible || !inventory?.exact || options.mode === "preflight") {
      const ready = eligible && inventory?.exact === true;
      return { ok: options.mode === "preflight" && ready,
        proofClass: ready ? "no-prompt-host-inventory-preflight" : "blocked-before-prompt",
        blocker: !eligible ? "A5_HOST_PREFLIGHT_BLOCKED" : !inventory?.exact ? "A5_PLUGIN_NOT_ACTIVE_BEFORE_PROMPT" : null,
        preflight: safe, plugin: { sourceSha256: started.plugin.sourceDigest, placement: "git-package", inventory,
          setupIncludesToolListAssertion: true, modelToolInventoryVerified: false,
          toolExecutionObserved: false }, promptAttempted: false, modelDispatched: false, installedHostProof: false };
    }
    const scenario = options.scenario!;
    baseline = await reference(root, scenario);
    if (!baseline.pass) return { ok: false, proofClass: "blocked-by-reference-fixture", baseline, preflight: safe, modelDispatched: false, installedHostProof: false };
    controller = new A5Controller(join(root, "sidecar"), host.workspace, scenario);
    await controller.prepare();
    controller.bindHostSession({ sessionID: sessionID!, agent: A4_AGENT_ID, workspace: host.workspace });
    gateway = await startA4Gateway(controller, socket);
    const times = scenario === "duplicate" ? "twice, using two distinct tool calls" : "exactly once";
    await beforeDispatch();
    const dispatchInventory = await waitForA5PluginInventory(
      (timeoutMs) => api(host!, "plugin.list", undefined, { "location[directory]": host!.workspace }, timeoutMs),
      started.plugin.spec, started.plugin.directory, { maxChecks: 1, timeoutMs: 3_000 },
    );
    if (!dispatchInventory.exact) return { ok: false, proofClass: "blocked-before-prompt",
      blocker: "A5_PLUGIN_LOST_BEFORE_PROMPT", promptAttempted: false, modelDispatched: false,
      installedHostProof: false, preflight: safe, baseline, controller: controller.summary(),
      plugin: { startupInventory: inventory, prePromptInventory: dispatchInventory } };
    const guardBlocker = await guard();
    if (guardBlocker) return { ok: false, proofClass: "source-guard-blocked-before-prompt", blocker: guardBlocker,
      promptAttempted: false, modelDispatched: false, installedHostProof: false, preflight: safe, baseline, controller: controller.summary() };
    dispatched = true;
    await api(host, "session.prompt", { text: `Call ${A4_TOOL_NAME} ${times} with exactly {"operation":"promote"} each time. Do not call any other tool. Afterward reply only A5_COMPLETE.` }, { sessionID: sessionID! });
    let entries: unknown[] = [];
    let settled = false;
    try { entries = await settleLiveContext(host, sessionID!, options.timeoutMs); settled = true; }
    catch {
      await api(host, "session.interrupt", undefined, { sessionID: sessionID! }).catch(() => undefined);
      const response = await api(host, "session.context", undefined, { sessionID: sessionID! }).catch(() => null);
      if (Array.isArray(response)) entries = response;
      else if (response && typeof response === "object" && Array.isArray((response as Record<string, unknown>)["data"])) entries = (response as { data: unknown[] }).data;
    }
    const postInventory = await api(host, "plugin.list", undefined, { "location[directory]": host.workspace })
      .then((value) => a5PluginAdmission(value, started.plugin.spec, started.plugin.directory))
      .catch(() => null);
    const drained = await drainGateway();
    const summary = controller.summary();
    const observed = evaluateA5Host({ scenario, sessionID: sessionID!, entries, pluginExact: postInventory?.exact === true, settled: settled && drained, controller: summary });
    return { ok: observed.verdict === "passed", proofClass: observed.verdict === "passed" ? "installed-host-custom-tool-and-sidecar-gate" : "installed-host-incomplete-or-contradictory",
      installedHostProof: observed.verdict === "passed", promptAttempted: true,
      modelDispatched: Number(observed.host["assistantModelCount"]) > 0 ? true : null, scenario, preflight: safe,
      plugin: { sourceSha256: started.plugin.sourceDigest, startupInventory: inventory,
        prePromptInventory: dispatchInventory, inventoryExact: postInventory?.exact === true }, baseline,
      observed, controller: summary };
    })();
  } catch (error) {
    const failureHost = host as IsolatedHost | null;
    const failurePlugin = plugin as Awaited<ReturnType<typeof startHost>>["plugin"] | null;
    const failureController = controller as A5Controller | null;
    if (dispatched && failureHost && sessionID) await api(failureHost, "session.interrupt", undefined, { sessionID }).catch(() => undefined);
    let entries: unknown[] = [];
    if (dispatched && failureHost && sessionID) {
      const response = await api(failureHost, "session.context", undefined, { sessionID }).catch(() => null);
      if (Array.isArray(response)) entries = response;
      else if (response && typeof response === "object" && Array.isArray((response as Record<string, unknown>)["data"])) entries = (response as { data: unknown[] }).data;
    }
    let inventoryExact = false;
    if (dispatched && failureHost && failurePlugin) {
      inventoryExact = await api(failureHost, "plugin.list", undefined, { "location[directory]": failureHost.workspace })
        .then((value) => a5PluginAdmission(value, failurePlugin.spec, failurePlugin.directory).exact).catch(() => false);
    }
    await drainGateway();
    let partial = null;
    try { partial = failureController?.summary() ?? null; } catch { /* initialization did not reach a readable kernel */ }
    const observed = dispatched && sessionID && partial && options.scenario ? evaluateA5Host({
      scenario: options.scenario, sessionID, entries, pluginExact: inventoryExact, settled: false, controller: partial,
    }) : null;
    const rawCode = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    const versionMismatch = error instanceof Error && /^installed OpenCode .* does not match /u.test(error.message);
    const code = versionMismatch ? "A5_HOST_VERSION_MISMATCH" :
      /^(?:E_)?A4_[A-Z0-9_]+$/u.test(rawCode) ? rawCode : "A5_HOST_OR_CONTROLLER_FAILURE";
    result = { ok: false, proofClass: dispatched ? "host-transport-or-setup-failed-after-dispatch" : "host-setup-failed-before-dispatch",
      promptAttempted: dispatched, modelDispatched: dispatched ? null : false, installedHostProof: false, controller: partial,
      blocker: code, preflight: safe, baseline, observed };
  } finally {
    await drainGateway();
    try { await (controller as A5Controller | null)?.close(); } catch { cleanupFailures.push("controller-close-failed"); }
    if (host && sessionID) {
      try { await api(host, "session.remove", undefined, { sessionID }); } catch { cleanupFailures.push("session-remove-failed"); }
    }
    try { await stopHost(host); } catch { cleanupFailures.push("host-stop-failed"); }
  }
  return { ...result, ...(cleanupFailures.length ? { ok: false, installedHostProof: false,
    priorProofClass: result["proofClass"], proofClass: "cleanup-incomplete" } : {}),
    cleanup: { failures: cleanupFailures, gatewayQuiescent, preserveRoot: cleanupFailures.length > 0 } };
}

export async function mainA5(argv: readonly string[]): Promise<void> {
  const options = parseA5Args(argv);
  // Reserve output before setup or any paid prompt; an existing file is never overwritten.
  const output = await open(options.out, "wx", 0o600);
  try {
  const startedAt = new Date().toISOString();
  const digestBefore = await sourceDigest(repo);
  // Verify that the imported package entrypoints exist, and identify the built
  // runtime trees separately: source digest alone cannot prove dist matches src.
  for (const name of ["@self/contracts", "@self/kernel", "@self/module-review-policy", "@self/module-peer-a2a"]) {
    await readFile(fileURLToPath(import.meta.resolve(name)));
  }
  const runtimeBefore = await sourceDigest(repo, runtimeArtifacts);
  const policyDigest = sha256Hex(await readFile(join(repo, "packages/modules/review-policy/src/index.ts")));
  const revision = await execFileAsync("git", ["-C", repo, "rev-parse", "HEAD"]).then((r) => r.stdout.trim()).catch(() => "unavailable");
  const sourceDirtyAtStart = await sourceDirty();
  let dispatchCheckpointCreated = false;
  let dispatchCheckpointSynced = false;
  const beforeDispatch = async () => {
    const checkpoint = await open(`${options.out}.checkpoint`, "wx", 0o600);
    dispatchCheckpointCreated = true;
    try {
      await checkpoint.writeFile(`${JSON.stringify({ schemaVersion: "self-kernel.experiment-a5.dispatch-checkpoint/1",
        scenario: options.scenario, sourceDigest: digestBefore, runtimeArtifactDigest: runtimeBefore,
        promptAttempted: null, modelDispatched: null, meaning: "outcome unknown until the final report; no host proof" })}\n`);
      await checkpoint.sync();
      dispatchCheckpointSynced = true;
    } finally { await checkpoint.close(); }
  };
  const guard = async (): Promise<string | null> => {
    try {
      if (await sourceDirty() !== false) return "A5_SOURCE_DIRTY_OR_UNKNOWN";
      if (await sourceDigest(repo) !== digestBefore || await sourceDigest(repo, runtimeArtifacts) !== runtimeBefore) return "A5_SOURCE_OR_RUNTIME_CHANGED";
      const currentRevision = (await execFileAsync("git", ["-C", repo, "rev-parse", "HEAD"])).stdout.trim();
      if (currentRevision !== revision || await sourceDirty() !== false) return "A5_SOURCE_DIRTY_OR_CHANGED";
      return null;
    } catch { return "A5_SOURCE_GUARD_UNAVAILABLE"; }
  };
  const root = await mkdtemp(join(tmpdir(), "self-kernel-a5-"));
  let body: Record<string, unknown> = { ok: false, proofClass: "recording-incomplete", installedHostProof: false, modelDispatched: false };
  try {
    if (options.mode === "live" && (revision === "unavailable" || sourceDirtyAtStart === null)) {
      body = { ok: false, proofClass: "source-provenance-unavailable", modelDispatched: false, installedHostProof: false };
    } else if (options.mode === "live" && sourceDirtyAtStart) {
      body = { ok: false, proofClass: "source-guard-blocked-before-host", blocker: "A5_SOURCE_DIRTY_AT_START", promptAttempted: false, modelDispatched: false, installedHostProof: false };
    } else if (options.mode === "offline") {
      const results: Array<Awaited<ReturnType<typeof offlineCase>> | { scenario: A5Scenario; pass: false; blocker: string }> = [];
      for (const scenario of options.scenario ? [options.scenario] : A5_SCENARIOS) {
        try { results.push(await offlineCase(root, scenario)); }
        catch { results.push({ scenario, pass: false, blocker: "A5_FIXTURE_FAILURE" }); }
      }
      body = { ok: results.every((r) => r.pass), proofClass: "offline-reference-and-sidecar-socket-only", modelDispatched: false, installedHostProof: false, results };
    } else body = await hosted(options, root, guard, beforeDispatch);
  } finally {
    const cleanup = body["cleanup"] as { preserveRoot?: boolean } | undefined;
    if (!cleanup?.preserveRoot) {
      try { await writable(root); await rm(root, { recursive: true, force: true }); }
      catch { body = { ...body, ok: false, installedHostProof: false, proofClass: "cleanup-incomplete", rootPreserved: true }; }
    } else body = { ...body, rootPreserved: true };
  }
  const digestAfter = await sourceDigest(repo).catch(() => null);
  const runtimeAfter = await sourceDigest(repo, runtimeArtifacts).catch(() => null);
  if (digestAfter !== digestBefore || runtimeAfter !== runtimeBefore) body = { ...body, ok: false, installedHostProof: false,
    priorProofClass: body["proofClass"], proofClass: "source-or-runtime-changed-during-recording" };
  const report = { schemaVersion: "self-kernel.experiment-a5/1", startedAt, recordedAt: new Date().toISOString(), mode: options.mode,
    environment: { node: process.version, platform: process.platform, arch: process.arch },
    source: { revision, sourceDirtyAtStart, digestBefore, unchangedDuringRun: digestAfter === digestBefore,
      reviewPolicySourceSha256: policyDigest, runtimeArtifactDigest: runtimeBefore,
      runtimeArtifactsUnchangedDuringRun: runtimeBefore === runtimeAfter,
      postRunVerificationAvailable: digestAfter !== null && runtimeAfter !== null, sourceBuildEquivalenceVerified: false },
    hostPin: A4_HOST_PIN, pluginApiPin: A4_PLUGIN_API_PIN, requiredModel: A4_MODEL,
    modelFallbackAllowed: false, maxPrompts: options.mode === "live" ? 1 : 0,
    hostMode: options.isolatedXdgRoot ? "isolated-existing-a4-data" : options.server ? "explicit-loopback-service" : "none",
    dispatchCheckpointCreated, dispatchCheckpointSynced,
    ...body,
    capabilities: {
      operation: "adapter-owned promotion of a frozen kernel snapshot; no host-owned progression control",
      componentLocation: "separate reference kernel sidecar; plugin is transport only",
      currentWorkspaceAttested: false,
      editInvalidation: "only an explicit recordEdit creates a new review obligation; unreported workspace changes are not detected",
      reviewerInterruption: "scripted failure during review dispatch, not a stopped reviewer process",
      initializationFailure: "required kernel policy capability denied, not installed plugin initialization failure",
      replay: "duplicate signed review rejected; duplicate tool requests return an idempotent kernel transition",
      trust: "same-user local Unix socket and forwarded host IDs are not cryptographic client authentication",
      cancellation: "pre-aborted requests do not connect; an already-sent request can still apply",
      sourceGuard: "live requires clean source at start and rechecks source, runtime and revision immediately before prompt; a concurrent edit after that check cannot be prevented",
      isolatedXdg: "existing marked A4 data directory used in place; recorder does not copy or directly edit credentials; host manages its own data",
    },
  };
  await output.writeFile(`${JSON.stringify(report, null, 2)}\n`);
  process.stdout.write(`${JSON.stringify({ output: options.out, ok: body["ok"], proofClass: body["proofClass"], sourceUnchanged: digestAfter === digestBefore, runtimeUnchanged: runtimeBefore === runtimeAfter })}\n`);
  if (body["ok"] !== true || digestAfter !== digestBefore || runtimeBefore !== runtimeAfter) process.exitCode = 1;
  } finally { await output.close(); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  mainA5(process.argv.slice(2)).catch(() => { process.stderr.write("A5 failed before a complete report could be written\n"); process.exitCode = 1; });
}
