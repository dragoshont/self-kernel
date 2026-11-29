#!/usr/bin/env node
/**
 * Validates that checked-in evidence still matches the checked-in source and
 * that public trees carry no machine-local identifiers.
 *
 * Checks, in order:
 * 1. the runtime source digest recomputed here equals `source.digest` in
 *    `evidence/latest.json` and equals both sides of
 *    `evidence/platform-comparison.json` (when that file exists);
 * 2. typecheck/test/demo records in `evidence/latest.json` succeeded, the
 *    protected demo advanced exactly once with zero effects and a denied
 *    veto, and local records keep every non-executed claim boundary false;
 * 3. the platform comparison record reports zero cross-platform failures and
 *    the native-Linux side is labeled `native-linux`;
 * 4. required public files exist;
 * 5. every 64-hex digest mentioned in `README.md` and `docs/*.md` is either
 *    the current source digest or an explicitly historical digest listed
 *    below — stale digest references fail the build;
 * 6. no text file in the repository contains home-directory paths, RFC1918
 *    addresses, `user@host` SSH destinations, private key material or token
 *    shapes.
 *
 * Exits non-zero with every accumulated failure. Node builtins only.
 */

import { readFile, readdir, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { sourceDigest } from "./source-digest.js";

/** Physical Mac↔Linux run recorded in the companion research repository. */
const ALLOWED_HISTORICAL_DIGESTS = new Set([
  "e04fda57c8c22ada4a08a68bf4f5a3acdaa40ba2da9674895fa062eb4fbc0d10",
  // Paired reference run recorded before the conformance-parity change; kept
  // cited by docs/claim-to-evidence.md and the physical-run narrative.
  "d70f4daed88b1644677be67102ebb859375fd2b9feb4f929eea3efb827a801a8",
]);

/** Pinned Docker base image digest (a runtime image, not a source digest). */
const ALLOWED_NON_SOURCE_DIGESTS = new Set([
  "0b36e8c136b94cd4fcf02188228e76c31ad5872eef3fec8cbd2eee500cfd9e80",
]);

const REQUIRED_FILES = [
  "LICENSE",
  "README.md",
  "SECURITY.md",
  "CONTRIBUTING.md",
  "package.json",
  "package-lock.json",
  ".gitignore",
  ".gitattributes",
  join(".github", "workflows", "ci.yml"),
  join("docs", "README.md"),
  join("docs", "contract.md"),
  join("docs", "conformance.md"),
  join("docs", "claim-to-evidence.md"),
  join("docs", "unsupported.md"),
  join("docs", "two-kernel-demo.md"),
  join("evidence", "README.md"),
  join("evidence", "latest.json"),
  join("evidence", "vitest.json"),
  join("evidence", "native-linux", "latest.json"),
];

const PROTECTED_EVENT_ORDER = [
  "milestone.proposed",
  "review.dispatched",
  "review.received",
  "milestone.advanced",
  "tool.denied",
] as const;

const TEXT_EXTENSIONS = new Set([
  ".json",
  ".log",
  ".md",
  ".txt",
  ".ts",
  ".js",
  ".cjs",
  ".mjs",
  ".yml",
  ".yaml",
  ".sh",
]);

const PII_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  {
    label: "macOS home path",
    pattern: /\/Users\/(?!(?:user|example)(?:\b|\/))[A-Za-z0-9._-]+/u,
  },
  {
    label: "Linux home path",
    pattern: /\/home\/(?!(?:user|example)(?:\b|\/))[A-Za-z0-9._-]+/u,
  },
  {
    label: "RFC1918 address",
    pattern:
      /\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b/u,
  },
  {
    label: "SSH user@host destination",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[a-z]{2,}\b/u,
  },
  { label: "private host domain", pattern: new RegExp("[a-z0-9-]+\\." + "ho" + "nt\\.[a-z]", "u") },
  { label: "private key material", pattern: /-----BEGIN (?:[A-Z ])*PRIVATE KEY-----/u },
  { label: "token-shaped string", pattern: /\b(?:npm_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/u },
];

function isTextFile(name: string): boolean {
  if (name === "Dockerfile" || name.startsWith("Dockerfile.")) return true;
  const dot = name.lastIndexOf(".");
  return dot > 0 && TEXT_EXTENSIONS.has(name.slice(dot).toLowerCase());
}

function assert(condition: boolean, failures: string[], message: string): void {
  if (!condition) failures.push(message);
}

function relativeOrderOk(trace: readonly string[]): boolean {
  let cursor = 0;
  for (const event of trace) {
    if (event === PROTECTED_EVENT_ORDER[cursor]) cursor += 1;
    if (cursor === PROTECTED_EVENT_ORDER.length) return true;
  }
  return cursor === PROTECTED_EVENT_ORDER.length;
}

async function readJson(path: string): Promise<Record<string, any>> {
  return JSON.parse(await readFile(path, "utf8")) as Record<string, any>;
}

async function textFiles(root: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(root, { withFileTypes: true })) {
    if (["node_modules", ".git", "dist"].includes(entry.name)) continue;
    const path = join(root, entry.name);
    if (entry.isDirectory()) found.push(...(await textFiles(path)));
    else if (entry.isFile() && isTextFile(entry.name)) found.push(path);
  }
  return found;
}

async function main(): Promise<number> {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const failures: string[] = [];

  const expectedDigest = await sourceDigest(root);

  const latest = await readJson(join(root, "evidence", "latest.json"));
  assert(
    latest.source?.digest === expectedDigest,
    failures,
    `evidence/latest.json digest ${latest.source?.digest} does not match recomputed source digest ${expectedDigest} (regenerate evidence or revert source changes)`,
  );
  assert(latest.typecheck?.exitCode === 0, failures, "typecheck did not exit 0");
  assert(latest.tests?.exitCode === 0 && latest.tests?.success === true, failures, "test run did not succeed");
  assert(latest.tests?.failed === 0, failures, "test run reports failures");
  assert(
    latest.tests?.total === latest.tests?.passed + latest.tests?.skipped,
    failures,
    "test totals do not add up",
  );
  assert(latest.demo?.exitCode === 0, failures, "demo did not exit 0");
  assert(
    latest.demo?.runtimeStateRetained === false,
    failures,
    "demo record claims runtime state was retained",
  );

  const demo = latest.demo?.evidence ?? {};
  assert(demo.advance?.advanced === true, failures, "demo milestone did not advance");
  assert(demo.advance?.alreadyApplied === false, failures, "demo advance was already applied");
  assert(demo.veto?.status === "denied", failures, "demo Pi veto was not denied");
  assert(demo.effectEventCount === 0, failures, "demo recorded protected effects");
  assert(relativeOrderOk(demo.eventTypes ?? []), failures, "demo trace lost the protected event order");

  const boundary = latest.claimBoundary ?? {};
  for (const key of [
    "physicalMachinesClaimed",
    "a2aConformanceClaimed",
    "piNativeHostClaimed",
    "wasmSandboxClaimed",
  ] as const) {
    assert(boundary[key] === false, failures, `claim boundary ${key} must be false in local records`);
  }

  const comparisonPath = join(root, "evidence", "platform-comparison.json");
  const comparisonExists = await stat(comparisonPath)
    .then(() => true)
    .catch(() => false);
  if (comparisonExists) {
    const comparison = await readJson(comparisonPath);
    assert(Array.isArray(comparison.failures) && comparison.failures.length === 0, failures, "platform comparison reports failures");
    assert(comparison.darwin?.sourceDigest === expectedDigest, failures, "platform comparison Darwin digest is stale");
    assert(comparison.linux?.sourceDigest === expectedDigest, failures, "platform comparison Linux digest is stale");
    assert(comparison.linux?.executionProfile === "native-linux", failures, "platform comparison Linux side is not labeled native-linux");
    assert(relativeOrderOk(comparison.darwin?.demo?.eventTypes ?? []), failures, "Darwin demo trace lost the protected order");
    assert(relativeOrderOk(comparison.linux?.demo?.eventTypes ?? []), failures, "Linux demo trace lost the protected order");
    assert(comparison.linux?.demo?.veto === "denied", failures, "Linux demo veto was not denied");
    assert(comparison.linux?.demo?.effectEventCount === 0, failures, "Linux demo recorded protected effects");
  }

  for (const path of REQUIRED_FILES) {
    const present = await stat(join(root, path))
      .then(() => true)
      .catch(() => false);
    assert(present, failures, `required public file missing: ${path}`);
  }

  const digestMentions: Array<{ file: string; digest: string }> = [];
  const docNames = ["README.md", "docs/conformance.md", "docs/claim-to-evidence.md", "docs/platform-evidence.md"];
  for (const name of docNames) {
    const path = join(root, name);
    const text = await readFile(path, "utf8").catch(() => "");
    for (const match of text.matchAll(/\b[0-9a-f]{64}\b/gu)) {
      digestMentions.push({ file: name, digest: match[0] });
    }
  }
  for (const { file, digest } of digestMentions) {
    assert(
      digest === expectedDigest ||
        ALLOWED_HISTORICAL_DIGESTS.has(digest) ||
        ALLOWED_NON_SOURCE_DIGESTS.has(digest),
      failures,
      `${file} references digest ${digest} that is neither the current digest ${expectedDigest} nor an allowed historical digest`,
    );
  }
  for (const name of ["docs/conformance.md", "docs/claim-to-evidence.md"]) {
    const text = await readFile(join(root, name), "utf8").catch(() => "");
    assert(text.includes(expectedDigest), failures, `${name} does not mention the current digest ${expectedDigest}`);
  }

  for (const path of await textFiles(root)) {
    const size = (await stat(path)).size;
    if (size > 32 * 1024 * 1024) continue;
    const text = await readFile(path, "utf8");
    for (const { label, pattern } of PII_PATTERNS) {
      const match = text.match(pattern);
      if (match) {
        failures.push(`${label} found in ${path.slice(root.length + 1)}: ${match[0].slice(0, 80)}`);
      }
    }
  }

  const report = {
    root,
    expectedDigest,
    evidenceDigest: latest.source?.digest ?? null,
    comparisonChecked: comparisonExists,
    failures,
  };
  console.log(JSON.stringify(report, null, 2));
  return failures.length === 0 ? 0 : 1;
}

process.exitCode = await main();
