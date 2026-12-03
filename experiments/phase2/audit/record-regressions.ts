/** Package a previously executed targeted Vitest report, without running tests. */
import assert from "node:assert/strict";
import { readFile, mkdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { evidenceRoot, root, hash, sources, record, baselineDigest } from "../common.ts";

const raw = await readFile(join(tmpdir(), "opencode/phase2-targeted-regressions.raw.json"), "utf8");
const sanitized = raw.replaceAll(root, "<phase2-checkout>").replaceAll(resolve(root, "../self-kernel"), "<baseline-checkout>")
  .replace(/\/(?:private\/)?var\/folders\/[^\s"']+/gu, "<temporary-path>");
const report = JSON.parse(sanitized);
assert.equal(report.success, true);
assert.equal(report.numPassedTests, 114);
assert.equal(report.numFailedTests, 0);
assert.equal(report.numPendingTests, 1);
await mkdir(evidenceRoot, { recursive: true });
await writeFile(join(evidenceRoot, "regressions-vitest-01.json"), sanitized, { flag: "wx", mode: 0o600 });
const files = await sources(["experiments/phase2/audit/record-regressions.ts", "experiments/phase2/common.ts",
  "packages/conformance/test/contract-boundary.test.ts", "packages/conformance/test/reviewer-pairing.test.ts",
  "packages/conformance/test/independent-host.test.ts", "packages/conformance/test/kernel-gate.test.ts",
  "packages/conformance/test/peer-a2a.test.ts"]);
await record("regressions-01.json", { experiment: "phase2-affected-baseline-regressions", result: "PASS", baselineDigest,
  recordedAt: new Date().toISOString(), environment: { platform: process.platform, arch: process.arch, node: process.version },
  command: "node node_modules/vitest/vitest.mjs run <five recorded suites> --reporter=json --outputFile=<temporary-report>",
  tests: { passed: report.numPassedTests, failed: report.numFailedTests, skipped: report.numPendingTests,
    total: report.numTotalTests, testFiles: report.testResults.map((file: any) => file.name) },
  rawLocalReportSha256: hash(raw), sanitizedReport: "regressions-vitest-01.json", sanitizedReportSha256: hash(sanitized), files,
  realInferenceCalls: 0, additionalHostedCalls: 0, scope: "one Darwin targeted regression run, not the broad platform campaign" });
