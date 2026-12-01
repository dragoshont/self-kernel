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
import { DatabaseSync, type SQLOutputValue } from "node:sqlite";
import { isSignedReviewResult, type ReviewTaskRequest } from "@self/contracts";
import { verifyReviewSignature } from "@self/module-peer-a2a";

const [stateDir, runId] = process.argv.slice(2);
if (!stateDir || !runId) throw new Error("usage: <reviewer-state-dir> <runId>");

const dbPath = join(stateDir, "a2a-tasks.db");
const certPath = join(stateDir, "identity", "cert.pem");
const out = {
  runId,
  taskCount: 0,
  found: false,
  requestBindingVerified: false,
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
};

if (existsSync(dbPath)) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  let rows: Record<string, SQLOutputValue>[];
  try {
    db.exec("PRAGMA busy_timeout = 3000");
    rows = db
      .prepare(
        `SELECT task_id, request_json, state, result_json
           FROM remote_tasks
          WHERE json_extract(request_json, '$.runId') = ?`,
      )
      .all(runId);
  } finally {
    db.close();
  }
  out.taskCount = rows.length;
  const row = rows.length === 1 ? rows[0] : undefined;
  if (row) {
    if (typeof row.state !== "string") throw new Error("invalid persisted task state");
    out.taskState = row.state;
    if (row.result_json !== null) {
      if (typeof row.result_json !== "string" || typeof row.request_json !== "string") {
        throw new Error("invalid persisted task payload");
      }
      const request = JSON.parse(row.request_json) as ReviewTaskRequest;
      const signed: unknown = JSON.parse(row.result_json);
      if (!isSignedReviewResult(signed)) throw new Error("invalid persisted signed review");
      const { payload } = signed;
      out.found = true;
      out.requestBindingVerified = request.taskId === row.task_id && payload.taskId === row.task_id &&
        request.runId === runId && payload.runId === runId && payload.milestoneId === request.milestoneId &&
        payload.attempt === request.attempt && payload.snapshotDigest === request.snapshotDigest;
      out.runId = payload.runId;
      out.milestoneId = payload.milestoneId;
      out.attempt = payload.attempt;
      out.snapshotDigest = payload.snapshotDigest;
      out.verdict = payload.verdict;
      out.findingCodes = payload.findings.map((finding) => finding.code);
      out.findingSeverities = payload.findings.map((finding) => finding.severity);
      out.findingMessages = payload.findings.map(({ message }) =>
        message === "read ECONNRESET" ? message : "<detail withheld>");
      out.evidenceLabels = payload.evidence.map((evidence) => evidence.label);
      out.reviewer = {
        kernelId: signed.payload.reviewer.kernelId,
        spiffeId: signed.payload.reviewer.spiffeId,
      };
      out.issuedAt = signed.payload.issuedAt;
      out.expiresAt = signed.payload.expiresAt;
      let verified = false;
      if (existsSync(certPath)) {
        const cert = new X509Certificate(readFileSync(certPath, "utf8"));
        const uri = `URI:${payload.reviewer.spiffeId}`;
        if (cert.subjectAltName?.split(", ").includes(uri)) {
          const publicKeyPem = cert.publicKey.export({ type: "spki", format: "pem" }).toString();
          verified = await verifyReviewSignature(publicKeyPem, signed).then(() => true).catch(() => false);
        }
      }
      out.signature = { alg: signed.signature.alg, verified };
    }
  }
}

process.stdout.write(`${JSON.stringify(out)}\n`);
