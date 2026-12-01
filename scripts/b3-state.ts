#!/usr/bin/env node
/** Experiment B3 helper: read one run's durable milestone state on the worker. */
import { DatabaseSync } from "node:sqlite";

const [dbPath, runId] = process.argv.slice(2);
if (!dbPath || !runId) throw new Error("usage: <kernel.db> <runId>");
const db = new DatabaseSync(dbPath, { readOnly: true });
db.exec("PRAGMA busy_timeout = 3000");
const milestones = db
  .prepare("SELECT milestone_id, state, attempt, snapshot_digest FROM milestones WHERE run_id = ?")
  .all(runId) as Array<Record<string, unknown>>;
const transitions = db
  .prepare(
    "SELECT milestone_id, from_state, to_state, applied_at FROM transitions WHERE run_id = ? AND to_state = 'advanced'",
  )
  .all(runId) as Array<Record<string, unknown>>;
db.close();
process.stdout.write(`${JSON.stringify({ runId, milestones, advanced: transitions })}\n`);
