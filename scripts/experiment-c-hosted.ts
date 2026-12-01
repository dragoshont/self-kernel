#!/usr/bin/env node
/**
 * Opt-in hosted follow-up, NOT the published local C runner or record.
 *
 *   npx tsx scripts/experiment-c-hosted.ts --confirm-paid --out /absolute/path/new-private-report.jsonl
 *
 * Up to two paid prompts. The exclusive, mode-0600 JSONL journal is flushed
 * before dispatch and after each result; it includes session IDs and workspace
 * paths to support manual recovery if removal cannot be confirmed. Keep it
 * private. No token or dollar limit is enforced by the provider here.
 */
import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, open, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { runHosted, type CommandResult, type HostedHost } from "./experiment-c-hosted-core.js";
import { SOURCE_INCLUDES, sourceDigest } from "./source-digest.js";

const MAX_OUTPUT = 4_000_000;
function command(bin: string, args: string[], timeoutMs: number): Promise<CommandResult> {
  return new Promise((resolveResult) => {
    const child = spawn(bin, args, { stdio: ["ignore", "pipe", "ignore"] });
    const chunks: Buffer[] = [];
    let bytes = 0;
    let timedOut = false;
    let tooLarge = false;
    let settled = false;
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveResult({ code: tooLarge ? -1 : code, timedOut, stdout: tooLarge ? "" : Buffer.concat(chunks).toString("utf8") });
    };
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > MAX_OUTPUT) { tooLarge = true; child.kill("SIGKILL"); }
      else chunks.push(chunk);
    });
    child.on("error", () => finish(-1));
    child.on("close", finish);
  });
}

async function main(): Promise<void> {
  let out: string | null = null;
  let bin = "opencode";
  let laneTimeoutMs = 120_000;
  let confirmed = false;
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--confirm-paid") confirmed = true;
    else if (flag === "--out" || flag === "--bin" || flag === "--lane-timeout-ms") {
      const value = argv[++i];
      if (!value || value.startsWith("--")) throw new Error(`missing value for ${flag}`);
      if (flag === "--out") out = value;
      else if (flag === "--bin") bin = value;
      else laneTimeoutMs = Number(value);
    } else throw new Error(`unknown argument ${flag}`);
  }
  if (!confirmed) throw new Error("hosted calls require --confirm-paid");
  if (!out || !isAbsolute(out)) throw new Error("--out must be an absolute path to a new private report");
  const parent = await realpath(dirname(out));
  const root = await realpath(resolve(dirname(fileURLToPath(import.meta.url)), ".."));
  const fromRoot = relative(root, parent);
  if (fromRoot === "" || (fromRoot !== ".." && !fromRoot.startsWith(`..${sep}`) && !isAbsolute(fromRoot))) {
    throw new Error("report must be outside the repository");
  }
  const file = await open(join(parent, basename(out)), "wx", 0o600);
  const record = async (event: Record<string, unknown>) => {
    await file.writeFile(JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n");
    await file.sync();
  };
  const host: HostedHost = {
    command: (args, timeout) => command(bin, args, timeout),
    makeWorkspace: () => mkdtemp(join(tmpdir(), "self-kernel-c-hosted-")),
    removeWorkspace: (path) => rm(path, { recursive: true, force: true }),
  };
  try {
    let revision: string | null = null;
    let sourceDirty: boolean | null = null;
    try {
      const git = (...args: string[]) => execFileSync("git", args, {
        cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
      }).trim();
      revision = git("rev-parse", "HEAD");
      sourceDirty = git("status", "--porcelain", "--", ...SOURCE_INCLUDES).length > 0;
    } catch { /* an exported source tree has a digest but no Git provenance */ }
    const digestBefore = await sourceDigest(root);
    await record({ event: "provenance", revision, sourceDirty, digestBefore,
      environment: { platform: process.platform, arch: process.arch, node: process.version,
        transport: "installed OpenCode CLI to background-service API" } });
    const results = await runHosted(host, { laneTimeoutMs, cleanupTimeoutMs: 15_000, record });
    const digestAfter = await sourceDigest(root);
    const ok = digestAfter === digestBefore && results.length === 2 && results.every((result) => result.outcome === "pass");
    await record({ event: "settled", digestAfter, ok });
    if (!ok) process.exitCode = 1;
  } catch {
    try { await record({ event: "runner-error", reason: "runner-or-report-error; inspect prior journal entries" }); } catch { /* report itself failed */ }
    process.exitCode = 1;
  } finally {
    await file.close();
  }
}

main().catch((error) => {
  process.stderr.write(`experiment-c-hosted: ${String(error)}\n`);
  process.exitCode = 1;
});
