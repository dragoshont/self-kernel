#!/usr/bin/env node
/**
 * Experiment B3 helper: SIGKILL a worker process for a named run on Linux.
 * Matching is done against /proc/<pid>/cmdline (not `pkill -f`) so the helper's
 * own command line can never match the target pattern.
 */
import { readFileSync, readdirSync } from "node:fs";

const [runId, signal] = process.argv.slice(2);
if (!runId) throw new Error("usage: <runId> [SIGKILL|SIGTERM]");
const sig = signal === "SIGTERM" ? "SIGTERM" : "SIGKILL";
const killed: number[] = [];
for (const entry of readdirSync("/proc")) {
  if (!/^\d+$/.test(entry)) continue;
  let cmd = "";
  try {
    cmd = readFileSync(`/proc/${entry}/cmdline`, "utf8").replaceAll("\0", " ");
  } catch {
    continue;
  }
  if (!cmd.includes("packages/cli/src/main.ts") || !cmd.includes(" worker ")) continue;
  if (!cmd.includes(`--run-id ${runId}`)) continue;
  try {
    process.kill(Number(entry), sig);
    killed.push(Number(entry));
  } catch {
    /* already gone */
  }
}
process.stdout.write(`${JSON.stringify({ runId, signal: sig, killed })}\n`);
