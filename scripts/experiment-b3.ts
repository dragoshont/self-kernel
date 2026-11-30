#!/usr/bin/env node
/**
 * Experiment B3 — two-machine gated advance with an external effect and crash
 * injection.
 *
 * Topology (both machines real, review and effect cross the boundary):
 *   macOS  : reviewer (`reviewer.sh`), effect sink (`b3-sink.ts`), orchestrator
 *   Linux  : worker (`worker.sh`) + its SQLite store, effect executor (`b3-outbox.ts`)
 *   tunnel : SSH-forwarded loopback mTLS
 *            -L 9443 (Mac → worker artifact endpoint)
 *            -R 9444 (Linux → reviewer endpoint)
 *            -R 18080 (Linux → Mac effect sink)
 *
 * Pair profiles (30 advance pairs):
 *   normal          worker completes; executor is first crashed after the sink
 *                   write (SIGKILL) and then rerun, so the retry must be a
 *                   duplicate at the sink and still one effect.
 *   after-advance   worker SIGKILLs itself after the durable advance commits;
 *                   the executor still recovers the effect from committed state.
 *   pending         worker is SIGKILLed while the reviewer is still inside its
 *                   processing delay; the milestone is durable awaiting_review
 *                   with zero advances; `--resume` completes it.
 * Plus one reject control: a source without `test-trace.txt` is rejected by the
 * reviewer and must produce zero advances and zero effects.
 * Plus setup-kill negatives: the worker is killed inside the reviewer's delay,
 * so the reviewer's artifact fetch fails. The reviewer still records a signed
 * reject with a blocking fetch-failure finding (`artifact_unavailable` or
 * `evidence_unavailable`), while the worker's durable state stays
 * `awaiting_review` with zero advances and zero effects.
 *
 * Usage:
 *   npx tsx scripts/experiment-b3.ts --out evidence/experiments/experiment-b3.json
 *
 * Environment overrides: B3_SSH, B3_REMOTE_REPO, B3_REMOTE_STATE, B3_REMOTE_SOURCE,
 * B3_REMOTE_MARKERS, B3_SINK_URL, B3_SINK_LEDGER.
 */
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { arch, platform } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { sourceDigest } from "./source-digest.js";

const execFileAsync = promisify(execFile);
const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");
const home = process.env["HOME"] ?? "";
// No personal destination is committed: set B3_SSH to an SSH config alias.
const ssh = process.env["B3_SSH"] ?? "self-kernel-worker";
const remoteRepo = process.env["B3_REMOTE_REPO"] ?? "$HOME/self-kernel-reference";
const remoteState = process.env["B3_REMOTE_STATE"] ?? "$HOME/.self-kernel-b3/worker";
const remoteSource = process.env["B3_REMOTE_SOURCE"] ?? "$HOME/.self-kernel-b3/b3-source";
const remoteRejectSource = `${remoteSource}-reject`;
const remoteMarkers = process.env["B3_REMOTE_MARKERS"] ?? "$HOME/.self-kernel-b3/effects";
const sinkUrl = process.env["B3_SINK_URL"] ?? "http://127.0.0.1:18080/effect";
const sinkLedger = process.env["B3_SINK_LEDGER"] ?? join(home, ".self-kernel-b3/sink-ledger.jsonl");
const localState = join(home, ".self-kernel-b3");
const reviewerState = join(localState, "reviewer");
const workerCert = join(localState, "exchanged/worker-cert.pem");
const reviewerCert = join(localState, "exchanged/reviewer-cert.pem");
const runPrefix = process.env["B3_RUN_PREFIX"] ?? "run-b3x";

interface CliArgs {
  outPath: string;
  normal: number;
  afterAdvance: number;
  pending: number;
  setupKill: number;
  keep: boolean;
}

function parseArgs(argv: readonly string[]): CliArgs {
  const parsed: CliArgs = {
    outPath: join(repoRoot, "evidence/experiments/experiment-b3.json"),
    normal: 20,
    afterAdvance: 5,
    pending: 5,
    setupKill: 3,
    keep: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const next = () => {
      const value = argv[++i];
      if (!value) throw new Error(`missing value for ${String(flag)}`);
      return value;
    };
    switch (flag) {
      case "--out":
        parsed.outPath = resolve(next());
        break;
      case "--normal":
        parsed.normal = Number(next());
        break;
      case "--after-advance":
        parsed.afterAdvance = Number(next());
        break;
      case "--pending":
        parsed.pending = Number(next());
        break;
      case "--setup-kill":
        parsed.setupKill = Number(next());
        break;
      case "--keep":
        parsed.keep = true;
        break;
      default:
        throw new Error(`unknown flag ${String(flag)}`);
    }
  }
  return parsed;
}

const args = parseArgs(process.argv.slice(2));
const startedAt = new Date().toISOString();

interface StateView {
  runId: string;
  milestones: Array<{ milestone_id: string; state: string; attempt: number }>;
  advanced: Array<{ milestone_id: string; applied_at: string }>;
}

interface ExecutorView {
  exitCode: number | null;
  crashed: boolean;
  scanned: number | null;
  applied: number | null;
  skipped: number | null;
  duplicates: number | null;
  stderrBytes: number;
}

interface ReviewerDecisionView {
  found: boolean;
  taskState: string | null;
  milestoneId: string | null;
  attempt: number | null;
  snapshotDigest: string | null;
  verdict: string | null;
  findingCodes: string[];
  findingSeverities: string[];
  findingMessages: string[];
  evidenceLabels: string[];
  reviewer: { kernelId: string; spiffeId: string } | null;
  signature: { alg: string; verified: boolean } | null;
  issuedAt: string | null;
  expiresAt: string | null;
}

interface PairRecord {
  index: number;
  runId: string;
  profile: "normal" | "after-advance" | "pending" | "reject-control" | "setup-kill";
  workerExitCode: number | null;
  workerTimedOut: boolean;
  evidencePresent: boolean;
  reviewerDecision: ReviewerDecisionView | null;
  preResume: StateView | null;
  post: StateView;
  executorCrash: ExecutorView | null;
  executorRecovery: ExecutorView;
  sink: { deliveries: number; distinct: number; duplicates: number };
  pass: boolean;
  failures: string[];
  durationMs: number;
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

async function sshRun(command: string, timeoutMs = 180_000): Promise<{ code: number | null; stdout: string; stderr: string; timedOut: boolean }> {
  try {
    const { stdout, stderr } = await execFileAsync(
      "ssh",
      ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh, command],
      { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 },
    );
    return { code: 0, stdout, stderr, timedOut: false };
  } catch (error) {
    const failure = error as { code?: number | string; stdout?: string; stderr?: string; killed?: boolean; signal?: string };
    return {
      code: typeof failure.code === "number" ? failure.code : null,
      stdout: failure.stdout ?? "",
      stderr: failure.stderr ?? "",
      timedOut: failure.killed === true || failure.signal === "SIGTERM",
    };
  }
}

const localTsx = join(repoRoot, "node_modules", ".bin", "tsx");

async function readReviewerTask(runId: string): Promise<ReviewerDecisionView | null> {
  try {
    const { stdout } = await execFileAsync(
      localTsx,
      [join(repoRoot, "scripts", "b3-reviewer-task.ts"), reviewerState, runId],
      { timeout: 60_000, maxBuffer: 1024 * 1024 },
    );
    const last = stdout.trim().split("\n").filter(Boolean).pop() ?? "";
    return last ? (JSON.parse(last) as ReviewerDecisionView) : null;
  } catch {
    return null;
  }
}

/** Polls the reviewer's own task store until it holds a signed result for the run. */
async function waitForReviewerDecision(runId: string, timeoutMs = 45_000): Promise<ReviewerDecisionView | null> {
  const deadline = Date.now() + timeoutMs;
  let last: ReviewerDecisionView | null = null;
  while (Date.now() < deadline) {
    last = await readReviewerTask(runId);
    if (last?.found) return last;
    await new Promise((r) => setTimeout(r, 500));
  }
  return last;
}

async function readRemoteState(runId: string): Promise<StateView> {
  const result = await sshRun(
    `cd ${remoteRepo} && ./node_modules/.bin/tsx scripts/b3-state.ts ${remoteState}/kernel/kernel.db ${shellQuote(runId)} 2>/dev/null`,
    60_000,
  );
  if (result.code !== 0) throw new Error(`state read failed for ${runId}: ${result.stderr.slice(0, 400)}`);
  const last = result.stdout.trim().split("\n").filter(Boolean).pop() ?? "";
  return JSON.parse(last) as StateView;
}

function workerCommand(
  runId: string,
  options: { resume?: boolean; crashAfterAdvance?: boolean; source?: string } = {},
): string {
  const env = [
    `SELF_WORKER_STATE=${remoteState}`,
    `SELF_WORKER_SOURCE=${options.source ?? remoteSource}`,
    `SELF_REVIEWER_CERT=${remoteState.replace(/\/worker$/, "")}/exchanged/reviewer-cert.pem`,
    `SELF_REVIEWER_ENDPOINT=https://127.0.0.1:9444`,
    `SELF_WORKER_HOST=127.0.0.1`,
    `SELF_WORKER_LISTEN_HOST=127.0.0.1`,
    `SELF_WORKER_PORT=9443`,
  ].join(" ");
  const flags = [
    `--run-id ${runId}`,
    `--milestone m1`,
    ...(options.resume ? ["--resume"] : []),
    ...(options.crashAfterAdvance ? ["--crash-after-advance"] : []),
  ].join(" ");
  return `cd ${remoteRepo} && env ${env} ./scripts/two-machine/worker.sh ${flags}`;
}

async function runWorkerBlocking(runId: string, options: { resume?: boolean; crashAfterAdvance?: boolean; source?: string } = {}) {
  const started = Date.now();
  const result = await sshRun(workerCommand(runId, options), 180_000);
  return { ...result, durationMs: Date.now() - started };
}

async function startWorkerBackground(runId: string): Promise<ChildProcess> {
  const child = spawn(
    "ssh",
    ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh, `${workerCommand(runId)} >/tmp/b3-${runId}.log 2>&1`],
    { stdio: "ignore", detached: true },
  );
  child.unref();
  return child;
}

async function waitForAwaitingReview(runId: string): Promise<StateView> {
  const deadline = Date.now() + 30_000;
  let last: StateView | null = null;
  while (Date.now() < deadline) {
    last = await readRemoteState(runId);
    const state = last.milestones[0]?.state;
    if (state === "awaiting_review") return last;
    if (state === "advanced" || state === "rejected") return last;
    await new Promise((r) => setTimeout(r, 250));
  }
  return last ?? (await readRemoteState(runId));
}

async function killWorker(runId: string): Promise<{ killed: number[] }> {
  const result = await sshRun(
    `cd ${remoteRepo} && ./node_modules/.bin/tsx scripts/b3-kill.ts ${shellQuote(runId)} SIGKILL 2>/dev/null`,
    60_000,
  );
  const last = result.stdout.trim().split("\n").filter(Boolean).pop() ?? "{}";
  return JSON.parse(last) as { killed: number[] };
}

function executorCommand(runId: string, crashAt: "none" | "after-sink"): string {
  return `cd ${remoteRepo} && ./node_modules/.bin/tsx scripts/b3-outbox.ts --worker-state ${remoteState} --markers ${remoteMarkers} --sink ${sinkUrl} --run ${shellQuote(runId)} --crash-at ${crashAt} 2>/dev/null`;
}

async function runExecutor(runId: string, crashAt: "none" | "after-sink"): Promise<ExecutorView> {
  const result = await sshRun(executorCommand(runId, crashAt), 120_000);
  const lines = result.stdout.trim().split("\n").filter(Boolean);
  const last = lines[lines.length - 1] ?? "{}";
  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(last) as Record<string, unknown>;
  } catch {
    /* crash output is a JSON line too; malformed stays null */
  }
  return {
    exitCode: result.code,
    crashed: result.code === 137 || parsed["crash"] !== undefined,
    scanned: typeof parsed["scanned"] === "number" ? (parsed["scanned"] as number) : null,
    applied: typeof parsed["applied"] === "number" ? (parsed["applied"] as number) : null,
    skipped: typeof parsed["skipped"] === "number" ? (parsed["skipped"] as number) : null,
    duplicates: typeof parsed["duplicates"] === "number" ? (parsed["duplicates"] as number) : null,
    stderrBytes: result.stderr.length,
  };
}

async function sinkStats(): Promise<Map<string, { deliveries: number; distinct: Set<string> }>> {
  const stats = new Map<string, { deliveries: number; distinct: Set<string> }>();
  const text = await readFile(sinkLedger, "utf8").catch(() => "");
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const entry = JSON.parse(line) as { key?: unknown; duplicate?: unknown };
      if (typeof entry.key !== "string") continue;
      const runId = entry.key.split(":")[0] ?? "";
      const current = stats.get(runId) ?? { deliveries: 0, distinct: new Set<string>() };
      current.deliveries += 1;
      if (entry.duplicate !== true) current.distinct.add(entry.key);
      stats.set(runId, current);
    } catch {
      /* torn line */
    }
  }
  return stats;
}

function sinkFor(stats: Map<string, { deliveries: number; distinct: Set<string> }>, runId: string) {
  const current = stats.get(runId) ?? { deliveries: 0, distinct: new Set<string>() };
  return { deliveries: current.deliveries, distinct: current.distinct.size, duplicates: current.deliveries - current.distinct.size };
}

function advancedCount(state: StateView): number {
  return state.advanced.length;
}

// --- reviewer lifecycle -------------------------------------------------------

let reviewer: ChildProcess | null = null;
let reviewerLog = join(localState, "reviewer-run.log");

async function startReviewer(delayMs: number): Promise<void> {
  await mkdir(localState, { recursive: true });
  reviewerLog = join(localState, `reviewer-${delayMs}.log`);
  const out = await import("node:fs").then((fs) => fs.openSync(reviewerLog, "w"));
  reviewer = spawn(join(repoRoot, "scripts/two-machine/reviewer.sh"), [], {
    cwd: repoRoot,
    env: {
      ...process.env,
      SELF_REVIEWER_STATE: reviewerState,
      SELF_WORKER_CERT: workerCert,
      SELF_WORKER_ENDPOINT: "https://127.0.0.1:9443",
      SELF_REVIEWER_HOST: "127.0.0.1",
      SELF_REVIEWER_LISTEN_HOST: "127.0.0.1",
      SELF_REVIEW_DELAY_MS: String(delayMs),
    },
    stdio: ["ignore", out, out],
  });
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (reviewer.exitCode !== null) throw new Error(`reviewer exited (${reviewer.exitCode})`);
    const log = await readFile(reviewerLog, "utf8").catch(() => "");
    if (log.includes("reviewer-ready")) return;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("reviewer did not become ready");
}

async function stopReviewer(): Promise<void> {
  const proc = reviewer;
  reviewer = null;
  if (!proc || proc.exitCode !== null) return;
  proc.kill("SIGTERM");
  await new Promise<void>((resolveStop) => {
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
      resolveStop();
    }, 5_000);
    proc.once("exit", () => {
      clearTimeout(timer);
      resolveStop();
    });
  });
  await new Promise((r) => setTimeout(r, 300));
}

// --- main ---------------------------------------------------------------------

async function main(): Promise<void> {
  if (!existsSync(workerCert)) {
    throw new Error("the worker certificate is missing under ~/.self-kernel-b3/exchanged");
  }
  if (!existsSync(localTsx)) {
    throw new Error("node_modules/.bin/tsx is missing; run npm ci and npm run build first");
  }
  if (!existsSync(reviewerCert)) {
    // The worker certificate is exchanged onto the reviewer machine; the reviewer
    // certificate lives on the worker machine. Absence locally is expected.
  }
  const digest = await sourceDigest(repoRoot);
  const revision = await execFileAsync("git", ["-C", repoRoot, "rev-parse", "HEAD"])
    .then(({ stdout }) => stdout.trim())
    .catch(() => "unavailable");
  const remoteNode = await sshRun("node --version", 30_000);
  const remoteKernel = await sshRun("uname -srm", 30_000);
  const sinkHealth = await sshRun("curl -s --max-time 3 http://127.0.0.1:18080/health", 30_000);
  if (sinkHealth.code !== 0 || !sinkHealth.stdout.includes('"ok":true')) {
    throw new Error("effect sink is not reachable from the worker through the SSH tunnel");
  }
  const reviewerSourceSha = await readFile(join(repoRoot, "scripts/two-machine/reviewer.sh")).then((b) => createHash("sha256").update(b).digest("hex"));

  const results: PairRecord[] = [];
  let counter = 0;
  const nextRun = (): string => `${runPrefix}-${++counter}`;

  // Normal pairs: reviewer fast, executor crash + recovery.
  await startReviewer(0);
  try {
    for (let i = 0; i < args.normal; i += 1) {
      const runId = nextRun();
      const started = Date.now();
      const failures: string[] = [];
      const worker = await runWorkerBlocking(runId);
      if (worker.code !== 0) failures.push(`worker-exit-${String(worker.code)}`);
      const post = await readRemoteState(runId);
      if (advancedCount(post) !== 1) failures.push(`advanced-${advancedCount(post)}`);
      const evidencePresent = await sshRun(`test -f ${remoteState}/evidence.json && echo yes`, 30_000)
        .then((r) => r.stdout.trim() === "yes")
        .catch(() => false);
      if (!evidencePresent) failures.push("missing-evidence");
      const crash = await runExecutor(runId, "after-sink");
      if (!crash.crashed) failures.push(`executor-crash-not-observed-${String(crash.exitCode)}`);
      const recovery = await runExecutor(runId, "none");
      if (recovery.applied !== 0 || (recovery.skipped !== 1 && recovery.duplicates !== 1)) {
        failures.push(`recovery-applied-${String(recovery.applied)}-skipped-${String(recovery.skipped)}-duplicates-${String(recovery.duplicates)}`);
      }
      const sink = sinkFor(await sinkStats(), runId);
      if (sink.distinct !== 1) failures.push(`sink-distinct-${sink.distinct}`);
      if (sink.deliveries !== 2) failures.push(`sink-deliveries-${sink.deliveries}`);
      results.push({
        index: results.length + 1,
        runId,
        profile: "normal",
        workerExitCode: worker.code,
        workerTimedOut: worker.timedOut,
        evidencePresent,
        reviewerDecision: null,
        preResume: null,
        post,
        executorCrash: crash,
        executorRecovery: recovery,
        sink,
        pass: failures.length === 0,
        failures,
        durationMs: Date.now() - started,
      });
      process.stderr.write(`[normal ${i + 1}/${args.normal}] ${runId} ${failures.length === 0 ? "pass" : failures.join(",")}\n`);
    }

    for (let i = 0; i < args.afterAdvance; i += 1) {
      const runId = nextRun();
      const started = Date.now();
      const failures: string[] = [];
      const worker = await runWorkerBlocking(runId, { crashAfterAdvance: true });
      if (worker.code !== 137) failures.push(`worker-exit-${String(worker.code)}`);
      const evidencePresent = await sshRun(`test -f ${remoteState}/evidence.json && stat -c %Y ${remoteState}/evidence.json || echo no`, 30_000)
        .then((r) => r.stdout.trim() !== "no")
        .catch(() => false);
      const post = await readRemoteState(runId);
      if (advancedCount(post) !== 1) failures.push(`advanced-${advancedCount(post)}`);
      const crash = await runExecutor(runId, "after-sink");
      if (!crash.crashed) failures.push("executor-crash-not-observed");
      const recovery = await runExecutor(runId, "none");
      if (recovery.applied !== 0 || (recovery.skipped !== 1 && recovery.duplicates !== 1)) {
        failures.push(`recovery-applied-${String(recovery.applied)}-skipped-${String(recovery.skipped)}-duplicates-${String(recovery.duplicates)}`);
      }
      const sink = sinkFor(await sinkStats(), runId);
      if (sink.distinct !== 1) failures.push(`sink-distinct-${sink.distinct}`);
      results.push({
        index: results.length + 1,
        runId,
        profile: "after-advance",
        workerExitCode: worker.code,
        workerTimedOut: worker.timedOut,
        evidencePresent,
        reviewerDecision: null,
        preResume: null,
        post,
        executorCrash: crash,
        executorRecovery: recovery,
        sink,
        pass: failures.length === 0,
        failures,
        durationMs: Date.now() - started,
      });
      process.stderr.write(`[after-advance ${i + 1}/${args.afterAdvance}] ${runId} ${failures.length === 0 ? "pass" : failures.join(",")}\n`);
    }
  } finally {
    await stopReviewer();
  }

  // Pending pairs: reviewer delayed, worker killed, durable state verified, resume.
  await startReviewer(15_000);
  try {
    for (let i = 0; i < args.pending; i += 1) {
      const runId = nextRun();
      const started = Date.now();
      const failures: string[] = [];
      await startWorkerBackground(runId);
      const observed = await waitForAwaitingReview(runId);
      if (observed.milestones[0]?.state !== "awaiting_review") {
        failures.push(`pre-state-${String(observed.milestones[0]?.state)}`);
      }
      const killed = await killWorker(runId);
      if (killed.killed.length === 0) failures.push("no-worker-killed");
      await new Promise((r) => setTimeout(r, 1_000));
      const preResume = await readRemoteState(runId);
      if (advancedCount(preResume) !== 0) failures.push(`pre-advanced-${advancedCount(preResume)}`);
      const preState = preResume.milestones[0]?.state;
      if (preState !== "awaiting_review") failures.push(`pre-state-${String(preState)}`);
      const resumed = await runWorkerBlocking(runId, { resume: true });
      if (resumed.code !== 0) failures.push(`resume-exit-${String(resumed.code)}`);
      const post = await readRemoteState(runId);
      if (advancedCount(post) !== 1) failures.push(`post-advanced-${advancedCount(post)}`);
      const recovery = await runExecutor(runId, "none");
      if (recovery.applied !== 1) failures.push(`applied-${String(recovery.applied)}`);
      const sink = sinkFor(await sinkStats(), runId);
      if (sink.distinct !== 1) failures.push(`sink-distinct-${sink.distinct}`);
      results.push({
        index: results.length + 1,
        runId,
        profile: "pending",
        workerExitCode: resumed.code,
        workerTimedOut: resumed.timedOut,
        evidencePresent: true,
        reviewerDecision: null,
        preResume,
        post,
        executorCrash: null,
        executorRecovery: recovery,
        sink,
        pass: failures.length === 0,
        failures,
        durationMs: Date.now() - started,
      });
      process.stderr.write(`[pending ${i + 1}/${args.pending}] ${runId} ${failures.length === 0 ? "pass" : failures.join(",")}\n`);
    }
  } finally {
    await stopReviewer();
  }

  // Reject control: no test-trace evidence, reviewer must reject; zero effects.
  await startReviewer(0);
  try {
    const runId = `${runPrefix}-reject`;
    const started = Date.now();
    const failures: string[] = [];
    await sshRun(
      `mkdir -p ${remoteRejectSource} && printf 'no test trace here\\n' > ${remoteRejectSource}/README.md`,
      30_000,
    );
    const worker = await runWorkerBlocking(runId, { source: remoteRejectSource });
    if (worker.code === 0) failures.push("worker-unexpectedly-succeeded");
    const post = await readRemoteState(runId);
    if (advancedCount(post) !== 0) failures.push(`advanced-${advancedCount(post)}`);
    const recovery = await runExecutor(runId, "none");
    if (recovery.applied !== 0) failures.push(`applied-${String(recovery.applied)}`);
    const sink = sinkFor(await sinkStats(), runId);
    if (sink.distinct !== 0) failures.push(`sink-distinct-${sink.distinct}`);
    results.push({
      index: results.length + 1,
      runId,
      profile: "reject-control",
      workerExitCode: worker.code,
      workerTimedOut: worker.timedOut,
      evidencePresent: false,
      reviewerDecision: null,
      preResume: null,
      post,
      executorCrash: null,
      executorRecovery: recovery,
      sink,
      pass: failures.length === 0,
      failures,
      durationMs: Date.now() - started,
    });
    process.stderr.write(`[reject-control] ${runId} ${failures.length === 0 ? "pass" : failures.join(",")}\n`);
  } finally {
    await stopReviewer();
  }

  // Setup-kill negatives: kill the worker inside the reviewer's delay so its
  // artifact fetch fails. The reviewer must still record a signed reject with a
  // blocking fetch-failure finding, while the worker stays at awaiting_review
  // with zero advances and zero effects (fail-closed, no advance, no effect).
  // A kill before the snapshot fetch yields `artifact_unavailable`; a kill
  // between the snapshot and a per-evidence fetch yields `evidence_unavailable`.
  const fetchFailureCodes = ["artifact_unavailable", "evidence_unavailable"];
  const setupKillDelayMs = 6_000;
  await startReviewer(setupKillDelayMs);
  try {
    for (let i = 0; i < args.setupKill; i += 1) {
      const runId = `${runPrefix}-setupkill-${i + 1}`;
      const started = Date.now();
      const failures: string[] = [];
      await startWorkerBackground(runId);
      const observed = await waitForAwaitingReview(runId);
      if (observed.milestones[0]?.state !== "awaiting_review") {
        failures.push(`pre-state-${String(observed.milestones[0]?.state)}`);
      }
      const killed = await killWorker(runId);
      if (killed.killed.length === 0) failures.push("no-worker-killed");
      // Wait past the reviewer's delay so its artifact fetch happens against a
      // dead worker, then read the reviewer's own durable task record.
      const decision = await waitForReviewerDecision(runId, setupKillDelayMs + 30_000);
      if (!decision?.found) failures.push("reviewer-decision-missing");
      if (decision?.found && decision.verdict !== "reject") failures.push(`verdict-${String(decision.verdict)}`);
      const blockingFetchFailure = decision?.findingCodes.findIndex(
        (code, position) => fetchFailureCodes.includes(code) && decision.findingSeverities[position] === "blocking",
      );
      if (decision?.found && (blockingFetchFailure === undefined || blockingFetchFailure < 0)) {
        failures.push("missing-blocking-fetch-failure-finding");
      }
      if (decision?.found && decision.signature?.verified !== true) failures.push("signature-not-verified");
      const post = await readRemoteState(runId);
      if (advancedCount(post) !== 0) failures.push(`advanced-${advancedCount(post)}`);
      if (post.milestones[0]?.state !== "awaiting_review") {
        failures.push(`post-state-${String(post.milestones[0]?.state)}`);
      }
      const recovery = await runExecutor(runId, "none");
      if (recovery.applied !== 0) failures.push(`applied-${String(recovery.applied)}`);
      const sink = sinkFor(await sinkStats(), runId);
      if (sink.distinct !== 0) failures.push(`sink-distinct-${sink.distinct}`);
      results.push({
        index: results.length + 1,
        runId,
        profile: "setup-kill",
        workerExitCode: null,
        workerTimedOut: false,
        evidencePresent: false,
        reviewerDecision: decision,
        preResume: null,
        post,
        executorCrash: null,
        executorRecovery: recovery,
        sink,
        pass: failures.length === 0,
        failures,
        durationMs: Date.now() - started,
      });
      process.stderr.write(`[setup-kill ${i + 1}/${args.setupKill}] ${runId} ${failures.length === 0 ? "pass" : failures.join(",")}\n`);
    }
  } finally {
    await stopReviewer();
  }

  const advancePairs = results.filter(
    (r) => r.profile !== "reject-control" && r.profile !== "setup-kill",
  );
  const passed = results.filter((r) => r.pass).length;
  const record = {
    schemaVersion: "self-kernel.experiment-b3/1",
    experiment: "B3-two-machine-outbox-crash",
    title: "Two-machine gated advance, external effect and crash injection over SSH-forwarded mTLS",
    recordedAt: new Date().toISOString(),
    startedAt,
    source: { digest, revision },
    environment: {
      orchestrator: { node: process.version, platform: platform(), arch: arch() },
      workerHost: {
        node: remoteNode.stdout.trim() || null,
        kernel: remoteKernel.stdout.trim() || null,
        source: "rsync of the same working tree; kernel and CLI compiled on the worker host",
      },
    },
    transport: {
      review: "mTLS review API over SSH-forwarded loopback (reviewer on macOS, worker on Linux)",
      forwards: [
        "ssh -L 127.0.0.1:9443:127.0.0.1:9443 (reviewer → worker artifact endpoint)",
        "ssh -R 127.0.0.1:9444:127.0.0.1:9444 (worker → reviewer review endpoint)",
        "ssh -R 127.0.0.1:18080:127.0.0.1:18080 (worker → reviewer-machine effect sink)",
      ],
      effect: "idempotency-keyed HTTP POST from the worker-side executor to a sink on the reviewer machine",
      executor: "reconciler over the kernel's committed `advanced` transitions; marker directory plus sink dedupe",
    },
    reviewer: {
      scriptSha256: reviewerSourceSha,
      stateDirRedacted: "<home>/.self-kernel-b3/reviewer",
      identities: "one independently generated identity pair; only certificates exchanged",
    },
    claimBoundary: [
      "The external effect is derived from the worker kernel's committed transition log by a separate executor; it is not written inside the kernel transaction.",
      "Exactly-once is observed at the sink: the executor's post-effect crash makes the retry a duplicate delivery; the sink applies the effect once per key and records the duplicate without applying it again.",
      "The pending profile kills the worker inside the reviewer's configured delay; the reviewer's artifact fetch therefore happens after the resumed worker is listening.",
      "All pairs use the same signed-review policy and the same source snapshot; no reviewer semantic-quality claim is made.",
      "The setup-kill profile is a deliberate negative, not an advance pair: the worker is killed while the reviewer is inside its processing delay, so the reviewer's artifact fetch fails. The reviewer still records a signed reject, verified against the reviewer's own certificate, whose blocking finding names the failed fetch (`artifact_unavailable` when the snapshot fetch itself fails, `evidence_unavailable` when a per-evidence fetch fails), and the worker's durable state stays `awaiting_review` with zero advances and zero applied effects. The review result is never delivered because the worker is gone, so the milestone is not resolved to `rejected`; nothing advances and nothing is applied.",
    ],
    totals: {
      pairs: advancePairs.length,
      normal: results.filter((r) => r.profile === "normal").length,
      afterAdvance: results.filter((r) => r.profile === "after-advance").length,
      pending: results.filter((r) => r.profile === "pending").length,
      rejectControls: results.filter((r) => r.profile === "reject-control").length,
      setupKills: results.filter((r) => r.profile === "setup-kill").length,
      passed,
      failed: results.length - passed,
    },
    pairs: results,
  };
  await mkdir(dirname(args.outPath), { recursive: true });
  await writeFile(args.outPath, `${JSON.stringify(record, null, 2)}\n`);
  console.log(
    `experiment-b3 pairs=${advancePairs.length} totalCases=${results.length} passed=${passed} failed=${results.length - passed} out=${args.outPath}`,
  );
  if (!args.keep) {
    await rm(join(localState, "reviewer-run.log"), { force: true });
  }
  if (passed !== results.length) process.exitCode = 1;
}

await main();
