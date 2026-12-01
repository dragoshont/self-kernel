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
import { createHash, randomUUID } from "node:crypto";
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
const runPrefix = process.env["B3_RUN_PREFIX"] ?? `run-b3-${randomUUID()}`;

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
  if ([parsed.normal, parsed.afterAdvance, parsed.pending, parsed.setupKill].some(
    (count) => !Number.isSafeInteger(count) || count < 0,
  )) throw new Error("profile counts must be non-negative integers");
  return parsed;
}

const args = parseArgs(process.argv.slice(2));
const startedAt = new Date().toISOString();

interface MilestoneView {
  milestone_id: string;
  state: string;
  attempt: number;
  snapshot_digest: string;
}

interface StateView {
  runId: string;
  milestones: MilestoneView[];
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
  runId: string;
  taskCount: number;
  found: boolean;
  requestBindingVerified: boolean;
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
  evidencePresent: boolean | null;
  reviewerDecision: ReviewerDecisionView | null;
  preResume: StateView | null;
  preKill?: StateView;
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

async function readReviewerTask(runId: string): Promise<ReviewerDecisionView> {
  const { stdout } = await execFileAsync(
    localTsx,
    [join(repoRoot, "scripts", "b3-reviewer-task.ts"), reviewerState, runId],
    { timeout: 10_000, maxBuffer: 1024 * 1024 },
  ).catch(() => { throw new Error("reviewer task read failed"); });
  const result = JSON.parse(stdout) as ReviewerDecisionView;
  if (!Number.isSafeInteger(result.taskCount) || result.taskCount < 0) {
    throw new Error("reviewer task count is invalid");
  }
  return result;
}

/** Polls the reviewer's own task store until it holds a signed result for the run. */
async function waitForReviewerDecision(runId: string, timeoutMs = 45_000): Promise<ReviewerDecisionView | null> {
  const deadline = Date.now() + timeoutMs;
  let last: ReviewerDecisionView | null = null;
  while (Date.now() < deadline) {
    last = await readReviewerTask(runId);
    if (last.found || last.taskCount > 1) return last;
    await new Promise((r) => setTimeout(r, 500));
  }
  return last;
}

async function readRemoteState(runId: string, beforeRun = false): Promise<StateView> {
  const db = `${remoteState}/kernel/kernel.db`;
  const readState = `./node_modules/.bin/tsx scripts/b3-state.ts ${db} ${shellQuote(runId)}`;
  const empty = shellQuote(JSON.stringify({ runId, milestones: [], advanced: [] }));
  const command = beforeRun ? `if test -e ${db}; then ${readState}; else printf '%s\\n' ${empty}; fi` : readState;
  const result = await sshRun(
    `cd ${remoteRepo} && (${command})`,
    60_000,
  );
  if (result.code !== 0) throw new Error("worker state read failed");
  const state = JSON.parse(result.stdout) as StateView;
  if (state.runId !== runId || !Array.isArray(state.milestones) || !Array.isArray(state.advanced)) {
    throw new Error("worker state does not identify the expected run");
  }
  return state;
}

async function readWorkerDigest(): Promise<string> {
  const program = "import { sourceDigest } from './scripts/source-digest.ts'; console.log(await sourceDigest());";
  const result = await sshRun(`cd ${remoteRepo} && node --import tsx --input-type=module -e ${shellQuote(program)}`, 60_000);
  const digest = result.stdout.trim();
  if (result.code !== 0 || !/^[0-9a-f]{64}$/u.test(digest)) throw new Error("worker source digest unavailable");
  return digest;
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
  if (result.code !== 0) throw new Error("worker stop helper failed");
  const parsed = JSON.parse(result.stdout) as { killed?: unknown };
  if (!Array.isArray(parsed.killed) || !parsed.killed.every(Number.isSafeInteger)) {
    throw new Error("worker stop helper returned invalid data");
  }
  return { killed: parsed.killed };
}

function executorCommand(runId: string, crashAt: "none" | "after-sink"): string {
  return `cd ${remoteRepo} && ./node_modules/.bin/tsx scripts/b3-outbox.ts --worker-state ${remoteState} --markers ${remoteMarkers} --sink ${sinkUrl} --run ${shellQuote(runId)} --crash-at ${crashAt}`;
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
  const text = await readFile(sinkLedger, "utf8").catch(() => { throw new Error("fixture sink ledger unavailable"); });
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const entry = JSON.parse(line) as { key?: unknown; duplicate?: unknown };
      if (typeof entry.key !== "string") throw new Error("missing ledger key");
      const runId = entry.key.split(":")[0] ?? "";
      const current = stats.get(runId) ?? { deliveries: 0, distinct: new Set<string>() };
      current.deliveries += 1;
      if (entry.duplicate !== true) current.distinct.add(entry.key);
      stats.set(runId, current);
    } catch {
      throw new Error("fixture sink ledger is malformed");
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

function sameMilestone(left: MilestoneView | undefined, right: MilestoneView | undefined): boolean {
  return left !== undefined && right !== undefined && left.milestone_id === right.milestone_id &&
    Number.isInteger(left.attempt) && left.attempt > 0 && left.attempt === right.attempt &&
    /^[0-9a-f]{64}$/u.test(left.snapshot_digest) && left.snapshot_digest === right.snapshot_digest;
}

async function reserveRuns(runIds: readonly string[]): Promise<void> {
  const dir = join(localState, "b3-run-prefixes");
  await mkdir(dir, { recursive: true });
  await mkdir(join(dir, runPrefix)).catch(() => {
    throw new Error("unable to reserve run prefix; use a fresh prefix");
  });
  const ledger = await sinkStats();
  for (const runId of runIds) {
    const [state, review] = await Promise.all([readRemoteState(runId, true), readReviewerTask(runId)]);
    if (state.milestones.length !== 0 || state.advanced.length !== 0 || review.taskCount !== 0 || ledger.has(runId)) {
      throw new Error("run already exists in worker, reviewer or sink state; use a fresh prefix");
    }
  }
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

async function collectPairs(results: PairRecord[], advanceIds: string[], rejectId: string, setupKillIds: string[]): Promise<void> {
  let counter = 0;
  const nextRun = (): string => advanceIds[counter++]!;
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
        evidencePresent: null,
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
      if (!sameMilestone(preResume.milestones[0], post.milestones[0])) failures.push("resume-milestone-binding");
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
        evidencePresent: null,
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
    const runId = rejectId;
    const started = Date.now();
    const failures: string[] = [];
    await sshRun(
      `mkdir -p ${remoteRejectSource} && printf 'no test trace here\\n' > ${remoteRejectSource}/README.md`,
      30_000,
    );
    const worker = await runWorkerBlocking(runId, { source: remoteRejectSource });
    if (worker.code === null || worker.code === 0 || worker.timedOut) failures.push("worker-reject-not-observed");
    const post = await readRemoteState(runId);
    if (advancedCount(post) !== 0) failures.push(`advanced-${advancedCount(post)}`);
    if (post.milestones.length !== 1 || post.milestones[0]?.state !== "rejected") failures.push("worker-state-not-rejected");
    const recovery = await runExecutor(runId, "none");
    if (recovery.exitCode !== 0 || recovery.applied !== 0) failures.push("zero-effect-recovery-not-observed");
    const sink = sinkFor(await sinkStats(), runId);
    if (sink.deliveries !== 0) failures.push(`sink-deliveries-${sink.deliveries}`);
    results.push({
      index: results.length + 1,
      runId,
      profile: "reject-control",
      workerExitCode: worker.code,
      workerTimedOut: worker.timedOut,
      evidencePresent: null,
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
  const setupKillDelayMs = 15_000;
  await startReviewer(setupKillDelayMs);
  try {
    for (let i = 0; i < args.setupKill; i += 1) {
      const runId = setupKillIds[i]!;
      const started = Date.now();
      const failures: string[] = [];
      await startWorkerBackground(runId);
      const observed = await waitForAwaitingReview(runId);
      if (observed.milestones.length !== 1 || advancedCount(observed) !== 0 || observed.milestones[0]?.state !== "awaiting_review") {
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
      if (decision?.found && (decision.signature?.verified !== true || decision.signature.alg !== "ES256" ||
        decision.reviewer?.kernelId !== "reviewer-1" || decision.reviewer.spiffeId !== "spiffe://self.local/kernel/reviewer-1")) {
        failures.push("reviewer-signature-or-identity-not-verified");
      }
      const post = await readRemoteState(runId);
      if (advancedCount(post) !== 0) failures.push(`advanced-${advancedCount(post)}`);
      if (post.milestones.length !== 1 || post.milestones[0]?.state !== "awaiting_review") {
        failures.push(`post-state-${String(post.milestones[0]?.state)}`);
      }
      const milestone = post.milestones[0];
      if (!milestone || !sameMilestone(observed.milestones[0], milestone) || decision?.taskState !== "completed" ||
        decision.taskCount !== 1 || !decision.requestBindingVerified || decision.runId !== runId ||
        decision.milestoneId !== milestone.milestone_id || decision.attempt !== milestone.attempt ||
        decision.snapshotDigest !== milestone.snapshot_digest) failures.push("reviewer-task-binding");
      const recovery = await runExecutor(runId, "none");
      if (recovery.exitCode !== 0 || recovery.applied !== 0) failures.push("zero-effect-recovery-not-observed");
      const sink = sinkFor(await sinkStats(), runId);
      if (sink.deliveries !== 0) failures.push(`sink-deliveries-${sink.deliveries}`);
      results.push({
        index: results.length + 1,
        runId,
        profile: "setup-kill",
        workerExitCode: null,
        workerTimedOut: false,
        evidencePresent: null,
        reviewerDecision: decision,
        preResume: null,
        preKill: observed,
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
}

async function main(): Promise<void> {
  if (!existsSync(workerCert)) throw new Error("the exchanged worker certificate is missing");
  if (!existsSync(localTsx)) throw new Error("tsx is missing; run npm ci and npm run build first");
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}$/u.test(runPrefix)) throw new Error("invalid B3 run prefix");
  const digest = await sourceDigest(repoRoot);
  const revision = await execFileAsync("git", ["-C", repoRoot, "rev-parse", "HEAD"]).then(({ stdout }) => stdout.trim());
  const workerDigestBefore = await readWorkerDigest();
  if (workerDigestBefore !== digest) throw new Error("worker source digest does not match the reviewer checkout");
  const remoteNode = await sshRun("node --version", 30_000);
  const remoteKernel = await sshRun("uname -srm", 30_000);
  const sinkUrlValue = new URL(sinkUrl);
  const sinkHealth = await sshRun(
    `curl -s --max-time 3 ${shellQuote(new URL("/health", sinkUrlValue).toString())}`,
    30_000,
  );
  let sinkIdentity: { ok?: unknown; ledgerSha256?: unknown } = {};
  try {
    sinkIdentity = JSON.parse(sinkHealth.stdout) as typeof sinkIdentity;
  } catch {
    throw new Error("effect sink health response is malformed");
  }
  const expectedLedgerSha256 = createHash("sha256").update(resolve(sinkLedger)).digest("hex");
  if (sinkHealth.code !== 0 || sinkIdentity.ok !== true || sinkIdentity.ledgerSha256 !== expectedLedgerSha256) {
    throw new Error("effect sink or its ledger does not match the recorder configuration");
  }
  const reviewerSource = await readFile(join(repoRoot, "scripts/two-machine/reviewer.sh"));
  const reviewerSourceSha = createHash("sha256").update(reviewerSource).digest("hex");
  const results: PairRecord[] = [];
  const advanceIds = Array.from({ length: args.normal + args.afterAdvance + args.pending }, (_, i) => `${runPrefix}-${i + 1}`);
  const rejectId = `${runPrefix}-reject`;
  const setupKillIds = Array.from({ length: args.setupKill }, (_, i) => `${runPrefix}-setupkill-${i + 1}`);
  await reserveRuns([...advanceIds, rejectId, ...setupKillIds]);
  let recordingAborted = false;
  await collectPairs(results, advanceIds, rejectId, setupKillIds).catch(async () => {
    recordingAborted = true;
    await stopReviewer();
    console.error(`B3 recording stopped after ${results.length} completed pairs.`);
  });
  const workerDigestAfter = await readWorkerDigest().catch(() => null);
  const localDigestAfter = await sourceDigest(repoRoot).catch(() => null);
  if (workerDigestAfter !== digest || localDigestAfter !== digest) {
    recordingAborted = true;
    console.error("The final source measurement was unavailable or differed from the initial digest.");
  }
  const advancePairs = results.filter(
    (r) => r.profile !== "reject-control" && r.profile !== "setup-kill",
  );
  const passed = results.filter((r) => r.pass).length;
  const record = {
    schemaVersion: "self-kernel.experiment-b3/2",
    experiment: "B3-two-machine-outbox-crash",
    title: "Two-machine gated advance and fixture effects over SSH-forwarded loopback",
    recordedAt: new Date().toISOString(),
    startedAt,
    recordingAborted,
    source: { digest, revision, workerDigestBefore, workerDigestAfter, localDigestAfter },
    environment: {
      orchestrator: { node: process.version, platform: platform(), arch: arch() },
      workerHost: {
        node: remoteNode.stdout.trim() || null,
        kernel: remoteKernel.stdout.trim() || null,
        source: "canonical source digest measured on the worker before and after the matrix",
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
      "All pairs use the same signed-review policy; the reject control has no test-trace evidence. The setup-kill summary preserves the recorder's signature verification flag, not the signed result bytes.",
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
  if (recordingAborted || passed !== results.length) process.exitCode = 1;
}

await main();
