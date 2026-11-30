#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { arch, platform, release } from "node:os";
import { basename, join, resolve } from "node:path";
import { versions } from "node:process";
import { sourceDigest, SOURCE_INCLUDES } from "./source-digest.js";

interface CommandResult {
  command: string;
  exitCode: number;
  stdout: string;
  stderr: string;
}

const root = resolve(import.meta.dirname, "..");
const evidenceDir = resolve(
  process.env.SELF_EVIDENCE_DIR ?? join(root, "evidence"),
);
await mkdir(evidenceDir, { recursive: true });

function run(command: string, args: string[]): CommandResult {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: "utf8",
    env: process.env,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  return {
    command: [command, ...args].join(" "),
    exitCode: result.status ?? 1,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}

// Invoke the checked-in tool binaries directly: the recorded Linux host has a
// Node runtime but no npm/npx on PATH, and the evidence must describe the same
// command on both platforms.
const tscBin = join(root, "node_modules/typescript/bin/tsc");
const vitestBin = join(root, "node_modules/vitest/vitest.mjs");
const tsxBin = join(root, "node_modules/tsx/dist/cli.mjs");

const typecheck = run(process.execPath, [tscBin, "-b"]);
await writeFile(join(evidenceDir, "typecheck.log"), `${typecheck.stdout}${typecheck.stderr}`);
if (typecheck.exitCode !== 0) throw new Error("typecheck failed; see evidence/typecheck.log");

const tests = run(process.execPath, [
  vitestBin,
  "run",
  "--reporter=json",
  `--outputFile=${join(evidenceDir, "vitest.json")}`,
]);
await writeFile(join(evidenceDir, "vitest.log"), `${tests.stdout}${tests.stderr}`);
if (tests.exitCode !== 0) throw new Error("tests failed; see evidence/vitest.log");

// JSON reporters embed absolute checkout paths in test names. Rewrite them to
// repository-relative paths at record time so evidence never carries a
// machine-local prefix and sanitization stays a verification step.
await normalizeTestPaths(join(evidenceDir, "vitest.json"));

const runDir = await mkdtemp(join(evidenceDir, "local-demo-"));
let demoEvidence: unknown;
try {
  const demo = run(process.execPath, [
    tsxBin,
    "packages/cli/src/main.ts",
    "demo",
    "--state-dir",
    runDir,
  ]);
  await writeFile(join(evidenceDir, "local-demo.stdout.json"), demo.stdout);
  await writeFile(join(evidenceDir, "local-demo.stderr.log"), demo.stderr);
  if (demo.exitCode !== 0) throw new Error("local demo failed; see evidence logs");
  demoEvidence = JSON.parse(await readFile(join(runDir, "evidence.json"), "utf8"));
} finally {
  // Disposable demo state contains private keys, even when the demo fails.
  await makeWritable(runDir);
  await rm(runDir, { recursive: true, force: true });
}
const testJson = JSON.parse(
  await readFile(join(evidenceDir, "vitest.json"), "utf8"),
) as {
  numTotalTestSuites?: number;
  numTotalTests?: number;
  numPassedTests?: number;
  numFailedTests?: number;
  numPendingTests?: number;
  success?: boolean;
};
const referenceSourceDigest = await sourceDigest(root);

const summary = {
  recordedAt: new Date().toISOString(),
  source: {
    digest: referenceSourceDigest,
    algorithm: "sha256 canonical paths+raw bytes",
    includes: [...SOURCE_INCLUDES],
  },
  environment: {
    platform: platform(),
    release: release(),
    arch: arch(),
    node: process.version,
    v8: versions.v8,
  },
  executionProfile:
    process.env.SELF_EXECUTION_PROFILE ??
    (platform() === "linux" ? "linux-unspecified" : "darwin-local"),
  claimBoundary: {
    physicalMachinesClaimed: false,
    linuxClaimed: platform() === "linux",
    a2aConformanceClaimed: false,
    piNativeHostClaimed: false,
    wasmSandboxClaimed: false,
  },
  typecheck: { exitCode: typecheck.exitCode },
  tests: {
    exitCode: tests.exitCode,
    suites: testJson.numTotalTestSuites,
    total: testJson.numTotalTests,
    passed: testJson.numPassedTests,
    failed: testJson.numFailedTests,
    skipped: testJson.numPendingTests,
    success: testJson.success,
  },
  demo: {
    exitCode: 0,
    runDirName: basename(runDir),
    runtimeStateRetained: false,
    evidence: redactFilesystemPaths(demoEvidence),
  },
};
await writeFile(join(evidenceDir, "latest.json"), `${JSON.stringify(summary, null, 2)}\n`);
const sanitization = run(process.execPath, [tsxBin, "scripts/sanitize-evidence.ts", evidenceDir]);
await writeFile(join(evidenceDir, "sanitization.log"), `${sanitization.stdout}${sanitization.stderr}`);
if (sanitization.exitCode !== 0) throw new Error("evidence sanitization failed");
console.log(await readFile(join(evidenceDir, "latest.json"), "utf8"));

async function normalizeTestPaths(file: string): Promise<void> {
  const text = await readFile(file, "utf8");
  const rootPrefix = root.endsWith("/") ? root : `${root}/`;
  await writeFile(file, text.split(rootPrefix).join("<checkout>/"));
}

function redactFilesystemPaths<T>(value: T): T {
  return JSON.parse(
    JSON.stringify(value, (_key, item: unknown) =>
      typeof item === "string" && item.startsWith("/") ? basename(item) : item,
    ),
  ) as T;
}

async function makeWritable(path: string): Promise<void> {
  await chmod(path, 0o700).catch(() => undefined);
  const entries = await readdir(path, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    const child = join(path, entry.name);
    if (entry.isDirectory()) await makeWritable(child);
    else await chmod(child, 0o600).catch(() => undefined);
  }
}
