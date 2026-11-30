#!/usr/bin/env node
/**
 * Experiment B3 — worker-side effect executor (derived outbox).
 *
 * Runs on the worker machine next to the worker's SQLite store. It reads the
 * kernel's authoritative transition log, selects durable `advanced` transitions
 * for B3 runs, and performs one external effect per (run, milestone) at the
 * reviewer-machine sink. A local marker directory makes the executor resumable:
 * a crash before the marker causes a retry, and the sink's own idempotency key
 * makes the retry observably a duplicate rather than a second effect.
 *
 * This is a reconciler over durable state, not a kernel transaction participant:
 * the effect intent is derived from the committed transition, so a crash at any
 * point either leaves the transition absent (no effect) or leaves it present
 * (effect will be retried until acknowledged).
 *
 * Usage:
 *   npx tsx scripts/b3-outbox.ts \
 *     --worker-state <stateDir> --markers <dir> --sink <url> \
 *     [--run <runId>] [--once] [--crash-at before-sink|after-sink]
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

const args = process.argv.slice(2);
function flag(name: string): string | undefined {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
}
function has(name: string): boolean {
  return args.includes(name);
}

const workerState = flag("--worker-state");
const markers = flag("--markers");
const sink = flag("--sink");
const runFilter = flag("--run");
const once = has("--once");
const crashAt = flag("--crash-at") ?? "none";
if (!workerState || !markers || !sink) {
  throw new Error("usage: --worker-state <dir> --markers <dir> --sink <url> [--run id] [--once] [--crash-at before-sink|after-sink]");
}
if (!["none", "before-sink", "after-sink"].includes(crashAt)) {
  throw new Error("--crash-at must be none, before-sink or after-sink");
}
mkdirSync(markers, { recursive: true });

const dbPath = join(workerState, "kernel", "kernel.db");
if (!existsSync(dbPath)) throw new Error(`worker kernel database not found: ${dbPath}`);

const db = new DatabaseSync(dbPath, { readOnly: true });
const rows = (runFilter
  ? db
      .prepare(
        "SELECT run_id, milestone_id, from_state, to_state, applied_at FROM transitions WHERE to_state = 'advanced' AND run_id = ? ORDER BY applied_at",
      )
      .all(runFilter)
  : db
      .prepare(
        "SELECT run_id, milestone_id, from_state, to_state, applied_at FROM transitions WHERE to_state = 'advanced' AND run_id LIKE 'run-b3-%' ORDER BY applied_at",
      )
      .all()) as Array<{
  run_id: string;
  milestone_id: string;
  from_state: string;
  to_state: string;
  applied_at: string;
}>;
db.close();

const markerPath = (key: string): string =>
  join(markers, `${createHash("sha256").update(key).digest("hex")}.json`);

let applied = 0;
let skipped = 0;
let duplicates = 0;
const processed: string[] = [];
for (const row of rows) {
  const key = `${row.run_id}:${row.milestone_id}`;
  if (existsSync(markerPath(key))) {
    skipped += 1;
    continue;
  }
  if (crashAt === "before-sink") {
    process.stdout.write(`${JSON.stringify({ crash: "before-sink", key })}\n`);
    process.exit(137);
  }
  const response = await fetch(sink, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      key,
      runId: row.run_id,
      milestoneId: row.milestone_id,
      appliedAt: row.applied_at,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw new Error(`sink rejected ${key}: HTTP ${response.status}`);
  }
  const body = (await response.json()) as { duplicate?: boolean };
  if (body.duplicate === true) duplicates += 1;
  else applied += 1;
  if (crashAt === "after-sink") {
    process.stdout.write(`${JSON.stringify({ crash: "after-sink", key })}\n`);
    process.exit(137);
  }
  writeFileSync(markerPath(key), `${JSON.stringify({ key, at: new Date().toISOString() })}\n`);
  processed.push(key);
  if (once) break;
}

process.stdout.write(
  `${JSON.stringify({
    scanned: rows.length,
    applied,
    skipped,
    duplicates,
    processed,
    crashAt,
  })}\n`,
);
