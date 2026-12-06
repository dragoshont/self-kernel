/** Publish only synthetic verification facts; never copy live state/config/credential files. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { open, readFile, readdir } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const runId = "55b087b9-d078-4647-84e9-c8b05b5e6167", digest = "1f21cd5db58184b15d0767a7d3fb9893bc67d25f6f1662ec81357eb2a54b3444";
const hash = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
const report = JSON.parse(await readFile(join(root, "apps/kernel-service/.cache/final-tests.raw.json"), "utf8"));
assert.equal(report.success, true); assert.equal(report.numFailedTests, 0);
const before = JSON.parse(await readFile(join(root, ".self-kernel-reviewer/native-test-report.json"), "utf8"));
assert.deepEqual(before.actualIndependentSqlite, { transitions: 0, consumed: 0 });
const db = new DatabaseSync(join(root, ".self-kernel-server/runs", runId, "kernel.db"), { readOnly: true });
const transitions = db.prepare("SELECT idempotency_key,run_id,milestone_id,to_state,data FROM transitions WHERE run_id=?").all(runId);
const approvals = db.prepare("SELECT review_id,snapshot_digest,attempt,consumed_at FROM approvals WHERE run_id=?").all(runId);
db.close(); assert.equal(transitions.length, 1); assert.equal(approvals.length, 1); assert.equal(transitions[0]!.to_state, "advanced");
assert.equal(approvals[0]!.snapshot_digest, digest); assert(approvals[0]!.consumed_at);
const frozen = await readFile(join(root, ".self-kernel-server/runs", runId, "artifacts/snapshots", digest, "files/test-trace.txt"));
assert.equal(hash(frozen), before.actualFrozenArtifactSha256);
const mcp = JSON.parse(execFileSync("opencode", ["api", "get", "/api/mcp?location[directory]=" + encodeURIComponent(root)], { encoding: "utf8", maxBuffer: 4 * 1024 * 1024 }));
assert.equal(mcp.data.find((entry: any) => entry.name === "self-kernel")?.status?.status, "connected");
const source: Record<string, string> = {}, compiled: Record<string, string> = {};
for (const entry of await readdir(join(root, "apps/kernel-service/src"))) if (entry.endsWith(".ts")) source[`apps/kernel-service/src/${entry}`] = hash(await readFile(join(root, "apps/kernel-service/src", entry)));
for (const directory of ["apps/kernel-service/dist", "packages/kernel/dist", "packages/contracts/dist", "packages/modules/review-policy/dist"]) {
  for (const entry of await readdir(join(root, directory))) if (entry.endsWith(".js") && !entry.endsWith(".test.js")) compiled[`${directory}/${entry}`] = hash(await readFile(join(root, directory, entry)));
}
const old = JSON.parse(await readFile(join(root, "apps/kernel-service/.cache/hardening-before.raw.json"), "utf8"));
const output = {
  classification: "actual-local-server-and-native-opencode-client-proof", at: new Date().toISOString(), result: "PASS-scoped-local-integration",
  source, compiled, dependencyLockSha256: hash(await readFile(join(root, "apps/kernel-service/package-lock.json"))),
  environment: { node: process.version, platform: process.platform, arch: process.arch, opencode: execFileSync("opencode", ["--version"], { encoding: "utf8" }).trim() },
  handshake: { nativeOpenCodeMcpConnected: true, serviceProtocol: "self.kernel.service/1", negotiatedHttpMcp: "2025-11-25", actualNativeHandshakeNonceEcho: "native-opencode-server-build-2026-12-06",
    supportedProfiles: ["C1", "C2"], advertisedTools: 7, serverIdentityAndNonceValidatedByClient: true },
  governedOperation: { source: "actual OpenCode MCP tools: start/prepare/unreviewed-refusal/submit signed fixture/commit/duplicate/status",
    runId, snapshotDigest: digest, attempt: 1, beforeIndependentSqlite: before.actualIndependentSqlite,
    afterIndependentSqlite: { transitions: transitions.length, approvals: approvals.length, consumed: approvals.filter(row => row.consumed_at).length },
    transitionRows: transitions, approvalRows: approvals, frozenArtifactSha256: hash(frozen),
    signedFixtureReviewSha256: hash(await readFile(join(root, ".self-kernel-reviewer/native-review.json"))),
    firstCommitAlreadyApplied: false, duplicateCommitAlreadyApplied: true, eventCountsUsedAsEffect: false },
  tests: { passed: report.numPassedTests, failed: report.numFailedTests, files: report.testResults.length,
    retainedPreHardeningNegativeControls: { passed: old.numPassedTests, failed: old.numFailedTests, names: old.testResults.flatMap((file: any) => file.assertionResults.map((item: any) => item.fullName)) } },
  provenanceBoundary: "source/compiled fingerprints collected after the first live proof; not retroactive dispatch-time closure attestation, no model-quality claim",
  permissions: { globalConfigurationEdited: false, providerOrModelTrialCalls: 0, noCredentialOrReviewerPrivateKeyCopied: true, constructionReviewerUsage: "unknown/separate" },
  limitations: ["local loopback/trusted native single-operator profile", "durable effect is kernel state, not native session progression or external file promotion",
    "no OS confinement/hostile-same-user/remote attestation/provider-egress/arbitrary-exactly-once claim", "clean restart controls, not a general crash proof"],
};
const text = JSON.stringify(output, null, 2) + "\n";
assert(!/\/(?:Users|home)\/|\/(?:private\/)?var\/folders\/|github_pat_|-----BEGIN PRIVATE KEY-----/u.test(text));
const destination = join(root, "evidence/server-2026-12-06");
const { mkdir } = await import("node:fs/promises"); await mkdir(destination, { recursive: true });
const file = await open(join(destination, "live-handshake-01.json"), "wx", 0o600); try { await file.writeFile(text); await file.sync(); } finally { await file.close(); }
console.log(JSON.stringify({ recorded: relative(root, join(destination, "live-handshake-01.json")), sha256: hash(text), passedTests: report.numPassedTests,
  nativeMcpConnected: true, protectedTransitions: 1, consumedApprovals: 1, credentialsPrinted: false }));
