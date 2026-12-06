#!/usr/bin/env node
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { lstat, mkdir, open, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { canonicalJson, isReviewResultPayload, type ReviewTaskRequest } from "@self/contracts";
import { PublicReviewerPinSchema } from "./protocol.js";
const option = (name: string) => { const index = process.argv.indexOf(name); return index < 0 ? undefined : process.argv[index + 1]; };
const required = (name: string) => { const value = option(name); if (!value) throw new Error(`${name} is required`); return value; };
async function writeNew(path: string, text: string) { const file = await open(path, "wx", 0o600); try { await file.writeFile(text); await file.sync(); } finally { await file.close(); } }
if (process.argv[2] === "init") {
  const out = resolve(required("--out")), id = option("--id") ?? "reviewer", domain = option("--domain") ?? "self.local";
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(id) || !/^[a-z0-9.-]+$/u.test(domain)) throw new Error("Invalid reviewer identity");
  await mkdir(out, { mode: 0o700 });
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pin = PublicReviewerPinSchema.parse({ kernelId: id, spiffeId: `spiffe://${domain}/kernel/${id}`, roles: ["reviewer"], publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString() });
  await writeNew(join(out, "private-key.pem"), privateKey.export({ format: "pem", type: "pkcs8" }).toString());
  await writeNew(join(out, "public-pin.json"), JSON.stringify(pin, null, 2) + "\n");
  console.log(JSON.stringify({ initialized: true, directory: out, publicPin: "public-pin.json", privateKey: "private-key.pem", privateKeyPrinted: false }));
} else if (process.argv[2] === "sign") {
  const keyFile = required("--key"), keyStat = await lstat(keyFile);
  if (!keyStat.isFile() || keyStat.isSymbolicLink() || (keyStat.mode & 0o077) !== 0) throw new Error("Reviewer private key must be a private regular file");
  const key = createPrivateKey(await readFile(keyFile));
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("P-256 key required");
  const taskInput = JSON.parse(await readFile(required("--task"), "utf8")), task = (taskInput.task ?? taskInput) as ReviewTaskRequest;
  if (!task || typeof task.taskId !== "string" || typeof task.runId !== "string" || typeof task.snapshotDigest !== "string" || !Number.isInteger(task.attempt)) throw new Error("Actual pending review task required");
  const verdict = required("--verdict"); if (!["approve", "reject"].includes(verdict)) throw new Error("Verdict must be approve or reject");
  const pin = PublicReviewerPinSchema.parse(JSON.parse(await readFile(required("--pin"), "utf8")));
  const der = createPublicKey(key).export({ format: "der", type: "spki" });
  const pinned = createPublicKey(pin.publicKeyPem).export({ format: "der", type: "spki" }); if (!der.equals(pinned)) throw new Error("Private key does not match the public reviewer pin");
  const evidenceFile = option("--evidence"), evidence = evidenceFile ? JSON.parse(await readFile(evidenceFile, "utf8")) : [];
  if (!Array.isArray(evidence)) throw new Error("Evidence must be an explicit JSON array of label/digest records");
  if (verdict === "approve" && !evidenceFile) throw new Error("Approval requires explicit reviewer evidence; no automatic test-trace digest is invented");
  if (verdict === "approve" && (!Array.isArray(task.evidence) || evidence.length !== task.evidence.length
    || new Set(evidence.map(item => item.label)).size !== evidence.length || !task.evidence.every(label => evidence.some(item => item.label === label))
    || evidence.some(item => item.digest === "0".repeat(64)) || !evidence.some(item => item.label === "snapshot-digest" && item.digest === task.snapshotDigest))) {
    throw new Error("Evidence must match the task labels exactly, use nonzero digest references and bind the exact snapshot");
  }
  const now = Date.now(), expires = Math.min(now + 60_000, Date.parse(task.deadlineAt)); if (!Number.isFinite(expires) || expires <= now) throw new Error("Review task is expired");
  const payload = { reviewId: randomUUID(), taskId: task.taskId, runId: task.runId, milestoneId: task.milestoneId, snapshotDigest: task.snapshotDigest, attempt: task.attempt,
    reviewer: { kernelId: pin.kernelId, spiffeId: pin.spiffeId, role: "reviewer" }, verdict, findings: verdict === "reject" ? [{ code: "operator_reject", severity: "blocking", message: option("--reason") ?? "Operator rejected" }] : [],
    evidence, issuedAt: new Date(now).toISOString(), expiresAt: new Date(expires).toISOString() };
  if (!isReviewResultPayload(payload)) throw new Error("Invalid review payload/evidence");
  const kid = createHash("sha256").update(der).digest("hex"), header = Buffer.from(canonicalJson({ alg: "ES256", kid })).toString("base64url"), body = Buffer.from(canonicalJson(payload)).toString("base64url");
  const signature = sign("sha256", Buffer.from(`${header}.${body}`), { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
  await writeNew(resolve(required("--out")), JSON.stringify({ payload, signature: { alg: "ES256", kid, jws: `${header}.${body}.${signature}` } }, null, 2) + "\n");
  console.log(JSON.stringify({ signed: true, verdict, taskId: task.taskId, privateKeyPrinted: false }));
} else {
  console.log("Usage:\n  self-kernel-reviewer init --out <NEW private directory> [--id reviewer] [--domain self.local]\n  self-kernel-reviewer sign --key private-key.pem --pin public-pin.json --task task.json --verdict approve|reject --evidence evidence.json --out <NEW review.json>\nSigning records an explicit operator decision, not automated code-quality validation.");
}
