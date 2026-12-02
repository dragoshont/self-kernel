import { spawnSync } from "node:child_process";
import { access, mkdir, readFile, unlink, writeFile } from "node:fs/promises";
import { arch, platform, release } from "node:os";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";
import { digestOf, isReviewResultPayload, sha256Hex } from "@self/contracts";
import { sourceDigest } from "../source-digest.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const args = process.argv.slice(2);
if (args.length && (args.length !== 2 || args[0] !== "--output")) throw new Error("usage: record.ts [--output NEW_BASENAME.json]");
const outputName = args[1] ?? "latest.json";
if (!/^[A-Za-z0-9][A-Za-z0-9._-]*\.json$/.test(outputName)) throw new Error("output must be a JSON basename inside this fixture's evidence directory");
const evidenceDirectory = new URL("./evidence/", import.meta.url);
await mkdir(evidenceDirectory, { recursive: true });
const outputUrl = new URL(outputName, evidenceDirectory);
const exists = await access(outputUrl).then(() => true, (error: NodeJS.ErrnoException) => {
  if (error.code !== "ENOENT") throw error;
  return false;
});
if (exists) throw new Error("evidence is append-only; choose --output NEW_BASENAME.json rather than replacing an earlier record");
const priorEvidence = outputName !== "latest.json" ? await Promise.all([
  "latest.json",
  "audit-regression-2026-12-01.json",
].map(async (name) => {
  const bytes = await readFile(new URL(`./evidence/${name}`, import.meta.url));
  return { path: `scripts/independent-host/evidence/${name}`, sha256: sha256Hex(bytes) };
})) : undefined;
const sourceDigestBefore = await sourceDigest(root);
const revisionResult = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8", env: process.env });
const revision = revisionResult.status === 0 ? revisionResult.stdout.trim() : "";
if (!/^[0-9a-f]{40}$/u.test(revision)) throw new Error("recording revision is unavailable");

// Node subprocesses consume built package exports, while Vitest aliases source.
// Refuse a fresh standalone record if a coordinator's public guard fix has not
// yet reached the built package. This probe neither rebuilds nor edits it.
const vector = JSON.parse(await readFile(new URL("./signature-fixture.json", import.meta.url), "utf8"));
const arraySeverity = structuredClone(vector.signed.payload);
arraySeverity.findings = [{ code: "coercion", severity: ["blocking"], message: "public guard preflight" }];
const sparseFindings = structuredClone(vector.signed.payload);
sparseFindings.findings = new Array(1);
const builtContractChecks = {
  severityArrayRejected: !isReviewResultPayload(arraySeverity), sparseFindingsRejected: !isReviewResultPayload(sparseFindings),
};
if (!Object.values(builtContractChecks).every(Boolean)) throw new Error("built public contract is stale; coordinate its rebuild before recording evidence");

const executions: Array<{ command: string[]; exitCode: number | null; signal: string | null; stdoutSha256: string; stderrSha256: string; stderrBytes: number }> = [];
function run(args: string[]): string {
  const result = spawnSync(process.execPath, args, {
    cwd: root, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 120_000,
    env: { PATH: process.env.PATH ?? "", TMPDIR: process.env.TMPDIR ?? "", NO_COLOR: "1", TSX_DISABLE_CACHE: "1" },
  });
  executions.push({
    command: ["node", ...args], exitCode: result.status, signal: result.signal,
    stdoutSha256: sha256Hex(result.stdout ?? ""), stderrSha256: sha256Hex(result.stderr ?? ""),
    stderrBytes: Buffer.byteLength(result.stderr ?? ""),
  });
  if (result.error || result.status !== 0) {
    // Do not dump an environment, absolute stack paths or arbitrary diagnostics.
    throw new Error(`Evidence command failed: ${args[0]}; exit ${result.status}; see execution digest`);
  }
  return result.stdout;
}

run(["node_modules/typescript/bin/tsc", "-p", "scripts/independent-host/tsconfig.json"]);
const rawTestName = `${outputName}.vitest-${process.pid}.raw.json`;
const rawTestUrl = new URL(rawTestName, evidenceDirectory);
const testOutput = await (async () => {
  try {
    // Vitest 5 writes JSON to a file, not stdout. Keep even the transient raw
    // artifact inside this owned directory, then discard its absolute paths.
    run([
      "node_modules/vitest/vitest.mjs", "run", "packages/conformance/test/independent-host.test.ts",
      "packages/conformance/test/reviewer-pairing.test.ts", "packages/conformance/test/kernel-gate.test.ts",
      "packages/conformance/test/contract-boundary.test.ts", "packages/conformance/test/peer-a2a.test.ts", "--reporter=json",
      "--outputFile", `scripts/independent-host/evidence/${rawTestName}`,
    ]);
    return JSON.parse(await readFile(rawTestUrl, "utf8"));
  } finally {
    await unlink(rawTestUrl).catch((error: NodeJS.ErrnoException) => { if (error.code !== "ENOENT") throw error; });
  }
})();
const demo = JSON.parse(run(["--import", "tsx", "scripts/independent-host/demo.ts", "--compare-reference", "--crash-checks"]));
const coreImports = JSON.parse(run(["--import", "tsx", "scripts/independent-host/dependency-probe.mjs", "--core"]));
const extensionImports = JSON.parse(run(["scripts/independent-host/dependency-probe.mjs"]));
const sourceDigestAfter = await sourceDigest(root);
if (sourceDigestAfter !== sourceDigestBefore) throw new Error("source digest changed while recording independent-host evidence");

const record = {
  experiment: "independent-publisher-public-contract-0.1",
  recordedAt: new Date().toISOString(),
  result: demo.result,
  environment: { platform: platform(), release: release(), arch: arch(), node: process.version },
  provenance: {
    revision,
    sourceDigestBefore,
    sourceDigestAfter,
    measuredInputSetSha256: digestOf(demo.provenance.inputs),
    coverage: "declared public inputs + independent-host source/test + named consumer regression tests",
    recorderEffect: "source digest checked before and after; the append-only evidence file is outside the source-of-truth digest",
  },
  priorEvidence,
  builtContractChecks,
  executions,
  tests: {
    success: testOutput.success,
    passed: testOutput.numPassedTests, failed: testOutput.numFailedTests, pending: testOutput.numPendingTests,
    files: testOutput.testResults.map((file: { name: string; status: string; assertionResults: Array<{ fullName: string; status: string }> }) => ({
      path: relative(root, file.name).replaceAll("\\", "/"), status: file.status,
      assertions: file.assertionResults.map((assertion) => ({ name: assertion.fullName, status: assertion.status })),
    })),
  },
  importEvidence: { core: coreImports, unchangedExtension: extensionImports },
  demo,
  notExecuted: [
    "full-repository build/typecheck and full test suite (scoped no-emit typecheck + five named suites only)",
    "general network onboarding, certificate rotation or mTLS parity (the public facade accepts an explicit local reviewer pin only)",
    "Linux/Windows, physical machines, mTLS or general JOSE interoperability",
    "sudden power failure, hostile filesystem, hostile same-user native code or atomic external effect",
    "live/hosted models, semantic reviewer-quality evaluation or independent organizational signoff",
  ],
};
await writeFile(outputUrl, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600, flag: "wx" });
console.log(JSON.stringify({
  recorded: `scripts/independent-host/evidence/${outputName}`, result: record.result,
  tests: { passed: record.tests.passed, failed: record.tests.failed, pending: record.tests.pending },
  measuredInputSetSha256: record.provenance.measuredInputSetSha256,
}, null, 2));
