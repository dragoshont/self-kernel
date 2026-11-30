#!/usr/bin/env node
/**
 * Experiment B3 helper: read the reviewer's own durable review-task record for a
 * run, on the reviewer machine.
 *
 * The reviewer service persists every review task and its signed result in
 * `<state-dir>/a2a-tasks.db`, so a review outcome survives the worker dying
 * before the result can be delivered. This helper reads that record, verifies
 * the signature against the reviewer's own certificate, and prints one redacted
 * JSON line: identifiers, verdict, finding codes and messages, and whether the
 * signature verifies. No key material and no absolute paths are emitted.
 */
import { X509Certificate } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { verifyReviewSignature, type SignedReviewResult } from "@self/module-peer-a2a";

const [stateDir, runId] = process.argv.slice(2);
if (!stateDir || !runId) throw new Error("usage: <reviewer-state-dir> <runId>");

interface TaskRow {
  task_id: string;
  request_json: string;
  state: string;
  result_json: string | null;
  error: string | null;
  updated_at: string;
}

const dbPath = join(stateDir, "a2a-tasks.db");
const certPath = join(stateDir, "identity", "cert.pem");
const out = {
  runId,
  found: false,
  taskState: null as string | null,
  milestoneId: null as string | null,
  attempt: null as number | null,
  snapshotDigest: null as string | null,
  verdict: null as string | null,
  findingCodes: [] as string[],
  findingSeverities: [] as string[],
  findingMessages: [] as string[],
  evidenceLabels: [] as string[],
  reviewer: null as { kernelId: string; spiffeId: string } | null,
  signature: null as { alg: string; verified: boolean } | null,
  issuedAt: null as string | null,
  expiresAt: null as string | null,
  error: null as string | null,
};

if (existsSync(dbPath)) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  let rows: TaskRow[] = [];
  try {
    rows = db
      .prepare(
        `SELECT task_id, request_json, state, result_json, error, updated_at
           FROM remote_tasks
          WHERE json_extract(request_json, '$.runId') = ?
          ORDER BY updated_at DESC, task_id DESC`,
      )
      .all(runId) as TaskRow[];
  } finally {
    db.close();
  }
  const row = rows.find((entry) => entry.result_json !== null) ?? rows[0];
  if (row) {
    const request = JSON.parse(row.request_json) as {
      milestoneId?: string;
      attempt?: number;
      snapshotDigest?: string;
    };
    out.taskState = String(row.state);
    out.milestoneId = request.milestoneId ?? null;
    out.attempt = typeof request.attempt === "number" ? request.attempt : null;
    out.snapshotDigest = request.snapshotDigest ?? null;
    out.error = row.error;
    if (row.result_json) {
      const signed = JSON.parse(row.result_json) as SignedReviewResult;
      out.found = true;
      out.verdict = signed.payload.verdict;
      out.findingCodes = signed.payload.findings.map((finding) => finding.code);
      out.findingSeverities = signed.payload.findings.map((finding) => finding.severity);
      out.findingMessages = signed.payload.findings.map((finding) => finding.message);
      out.evidenceLabels = signed.payload.evidence.map((evidence) => evidence.label);
      out.reviewer = {
        kernelId: signed.payload.reviewer.kernelId,
        spiffeId: signed.payload.reviewer.spiffeId,
      };
      out.issuedAt = signed.payload.issuedAt;
      out.expiresAt = signed.payload.expiresAt;
      let verified = false;
      if (existsSync(certPath)) {
        const publicKeyPem = new X509Certificate(readFileSync(certPath, "utf8"))
          .publicKey.export({ type: "spki", format: "pem" })
          .toString();
        verified = await verifyReviewSignature(publicKeyPem, signed)
          .then(() => true)
          .catch(() => false);
      }
      out.signature = { alg: signed.signature.alg, verified };
    }
  }
}

process.stdout.write(`${JSON.stringify(out)}\n`);
