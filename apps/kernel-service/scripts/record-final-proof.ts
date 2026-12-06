/** Freeze the reviewed local build, then join observed native receipts with independent SQLite checks. */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { open, readFile, readdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const cache = join(root, "apps/kernel-service/.cache"), hash = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");
async function writeNew(path: string, value: unknown) {
  const text = JSON.stringify(value, null, 2) + "\n", file = await open(path, "wx", 0o600);
  try { await file.writeFile(text); await file.sync(); } finally { await file.close(); }
  return hash(text);
}
async function fingerprint() {
  const files: Record<string, string> = {};
  for (const directory of ["apps/kernel-service/src", "apps/kernel-service/tests", "apps/kernel-service/scripts", "apps/kernel-service/dist",
    "packages/kernel/dist", "packages/contracts/dist", "packages/modules/review-policy/dist"]) {
    for (const name of (await readdir(join(root, directory))).sort()) if (/\.(?:ts|js)$/u.test(name) && !name.endsWith(".d.ts")) {
      const path = `${directory}/${name}`; files[path] = hash(await readFile(join(root, path)));
    }
  }
  for (const path of ["package-lock.json", "apps/kernel-service/package-lock.json"]) files[path] = hash(await readFile(join(root, path)));
  return files;
}
if (process.argv[2] === "freeze") {
  await writeNew(join(cache, "final-runtime-closure.json"), { at: new Date().toISOString(), files: await fingerprint() });
  console.log(JSON.stringify({ reviewedLocalBuildFrozen: true, credentialValuesPrinted: false }));
} else if (process.argv[2] === "record") {
  const closure = JSON.parse(await readFile(join(cache, "final-runtime-closure.json"), "utf8")); assert.deepEqual(await fingerprint(), closure.files);
  const nativeText = await readFile(join(cache, "final-native-receipt.json"), "utf8"), native = JSON.parse(nativeText);
  const { runId, snapshotDigest, attempt } = native.binding;
  assert.match(runId, /^[a-f0-9-]{36}$/u); assert.match(snapshotDigest, /^[a-f0-9]{64}$/u); assert(Number.isInteger(attempt) && attempt > 0);
  assert.equal(native.handshake.serviceProtocol, "self.kernel.service/1"); assert.equal(native.handshake.nonce, "native-opencode-final-reviewed-build-2026-12-06");
  assert.equal(native.handshake.effectBoundary, "milestone.advance"); assert.equal(native.handshake.tools.length, 7);
  assert.equal(native.unreviewedError.code, "E_DENIED"); assert.equal(native.review.accepted, true);
  assert.equal(native.commit.alreadyApplied, false); assert.equal(native.duplicate.alreadyApplied, true);
  for (const result of [native.commit, native.duplicate]) {
    assert.equal(result.runId, runId); assert.equal(result.snapshotDigest, snapshotDigest); assert.equal(result.attempt, attempt); assert.equal(result.advanced, true);
  }
  const before = JSON.parse(await readFile(join(cache, "final-native-before.json"), "utf8")); assert.deepEqual(before, { transitions: 0, consumed: 0 });
  const db = new DatabaseSync(join(root, ".self-kernel-server/runs", runId, "kernel.db"), { readOnly: true });
  const transitions = db.prepare("SELECT idempotency_key,run_id,milestone_id,to_state,data FROM transitions WHERE run_id=?").all(runId);
  const approvals = db.prepare("SELECT review_id,snapshot_digest,attempt,consumed_at FROM approvals WHERE run_id=?").all(runId);
  db.close(); assert.equal(transitions.length, 1); assert.equal(transitions[0]!.to_state, "advanced"); assert.equal(approvals.length, 1);
  assert.equal(approvals[0]!.snapshot_digest, snapshotDigest); assert.equal(approvals[0]!.attempt, attempt); assert(approvals[0]!.consumed_at);
  const suite = async (name: string) => {
    const report = JSON.parse(await readFile(join(cache, name), "utf8")); assert.equal(report.success, true); assert.equal(report.numFailedTests, 0);
    return { passed: report.numPassedTests, failed: report.numFailedTests, files: report.testResults.length };
  };
  const output = { classification: "coordinator-observed-native-MCP-receipts-plus-independent-local-SQLite", at: new Date().toISOString(),
    result: "PASS-scoped-local-integration", closure, native, nativeReceiptSha256: hash(nativeText),
    independentSqlite: { before, after: { transitions: transitions.length, consumed: approvals.filter(row => row.consumed_at).length }, transitions, approvals },
    frozenArtifactSha256: hash(await readFile(join(root, ".self-kernel-server/runs", runId, "artifacts/snapshots", snapshotDigest, "files/test-trace.txt"))),
    suites: { app: await suite("reviewed-final-tests.raw.json"), referenceRoot: await suite("root-final-tests.raw.json") },
    boundary: "Fingerprints frozen before final native pass and unchanged at recording; local integrity check, not remote/OS attestation or external evidence truth validation.",
    noProviderModelDispatchInIntegrationTests: true, privateCredentialsCopied: false, globalConfigurationEdited: false, publicPush: false };
  const text = JSON.stringify(output); let decoded = text;
  for (let i = 0; i < 3; i++) {
    assert(!/\/(?:Users|home)\/|\/(?:private\/)?var\/folders\/|github_pat_|-----BEGIN (?:EC )?PRIVATE KEY-----/iu.test(decoded));
    decoded = decoded.replace(/%[0-9a-f]{2}/giu, value => String.fromCharCode(parseInt(value.slice(1), 16)));
  }
  for (const name of ["worker.token", "admin.token"]) assert(!text.includes((await readFile(join(root, ".self-kernel-server", name), "utf8")).trim()));
  const digest = await writeNew(join(root, "evidence/server-2026-12-06/live-handshake-02-reviewed.json"), output);
  console.log(JSON.stringify({ recorded: "evidence/server-2026-12-06/live-handshake-02-reviewed.json", sha256: digest, tests: output.suites, transitions: 1, consumed: 1 }));
} else throw new Error("Usage: record-final-proof.ts freeze|record (private coordinator receipts required)");
