#!/usr/bin/env node

import { readFile, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";

type Json = Record<string, unknown>;

function record(value: unknown, path: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${path} is not an object`);
  }
  return value as Record<string, unknown>;
}

function string(value: unknown, path: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${path} is not a non-empty string`);
  }
  return value;
}

function number(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`${path} is not a finite number`);
  }
  return value;
}

function boolean(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") throw new Error(`${path} is not a boolean`);
  return value;
}

function parseArgs(argv: string[]): { darwin: string; linux: string; output?: string } {
  let darwin: string | undefined;
  let linux: string | undefined;
  let output: string | undefined;
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!flag?.startsWith("--") || value === undefined) {
      throw new Error("usage: --darwin FILE --linux FILE [--output FILE]");
    }
    index += 1;
    if (flag === "--darwin") darwin = value;
    else if (flag === "--linux") linux = value;
    else if (flag === "--output") output = value;
    else throw new Error(`unknown option ${flag}`);
  }
  if (!darwin || !linux) throw new Error("--darwin and --linux are required");
  return { darwin: resolve(darwin), linux: resolve(linux), output: output ? resolve(output) : undefined };
}

async function readJson(path: string): Promise<Record<string, unknown>> {
  return record(JSON.parse(await readFile(path, "utf8")), path);
}

function getDemo(root: Record<string, unknown>, path: string) {
  const demo = record(root.demo, `${path}.demo`);
  const evidence = record(demo.evidence, `${path}.demo.evidence`);
  const proposal = record(evidence.proposal, `${path}.demo.evidence.proposal`);
  const review = record(evidence.review, `${path}.demo.evidence.review`);
  const submission = record(evidence.submission, `${path}.demo.evidence.submission`);
  const advance = record(evidence.advance, `${path}.demo.evidence.advance`);
  const veto = record(evidence.veto, `${path}.demo.evidence.veto`);
  const events = evidence.eventTypes;
  if (!Array.isArray(events) || !events.every((value) => typeof value === "string")) {
    throw new Error(`${path}.demo.evidence.eventTypes is invalid`);
  }
  return {
    exitCode: number(demo.exitCode, `${path}.demo.exitCode`),
    proposalState: string(proposal.state, `${path}.proposal.state`),
    blocked: boolean(proposal.blocked, `${path}.proposal.blocked`),
    proposalAttempt: number(proposal.attempt, `${path}.proposal.attempt`),
    proposalDigest: string(proposal.snapshotDigest, `${path}.proposal.snapshotDigest`),
    reviewDigest: string(review.snapshotDigest, `${path}.review.snapshotDigest`),
    reviewAttempt: number(review.attempt, `${path}.review.attempt`),
    submissionState: string(submission.state, `${path}.submission.state`),
    advanceState: string(advance.state, `${path}.advance.state`),
    advanced: boolean(advance.advanced, `${path}.advance.advanced`),
    vetoStatus: string(veto.status, `${path}.veto.status`),
    effectEventCount: number(evidence.effectEventCount, `${path}.effectEventCount`),
    eventTypes: events as string[],
  };
}

function checkPlatform(root: Record<string, unknown>, label: "darwin" | "linux") {
  const environment = record(root.environment, `${label}.environment`);
  const source = record(root.source, `${label}.source`);
  const typecheck = record(root.typecheck, `${label}.typecheck`);
  const tests = record(root.tests, `${label}.tests`);
  return {
    platform: string(environment.platform, `${label}.environment.platform`),
    node: string(environment.node, `${label}.environment.node`),
    arch: string(environment.arch, `${label}.environment.arch`),
    sourceDigest: string(source.digest, `${label}.source.digest`),
    executionProfile: string(root.executionProfile, `${label}.executionProfile`),
    typecheck: number(typecheck.exitCode, `${label}.typecheck.exitCode`),
    testsSuccess: boolean(tests.success, `${label}.tests.success`),
    testsFailed: number(tests.failed, `${label}.tests.failed`),
    testsPassed: number(tests.passed, `${label}.tests.passed`),
    testsTotal: number(tests.total, `${label}.tests.total`),
    demo: getDemo(root, label),
  };
}

function assertDemo(demo: ReturnType<typeof getDemo>, label: string): string[] {
  const failures: string[] = [];
  if (demo.exitCode !== 0) failures.push(`${label}: demo exit ${demo.exitCode}`);
  if (demo.proposalState !== "awaiting_review" || !demo.blocked) {
    failures.push(`${label}: proposal did not block for review`);
  }
  if (demo.proposalDigest !== demo.reviewDigest) failures.push(`${label}: digest mismatch`);
  if (demo.proposalAttempt !== demo.reviewAttempt) failures.push(`${label}: attempt mismatch`);
  if (demo.submissionState !== "approved") failures.push(`${label}: review not approved`);
  if (demo.advanceState !== "advanced" || !demo.advanced) failures.push(`${label}: transition not advanced`);
  if (demo.vetoStatus !== "denied") failures.push(`${label}: Pi veto not denied`);
  if (demo.effectEventCount !== 0) failures.push(`${label}: veto recorded an effect`);
  for (const required of [
    "milestone.proposed",
    "review.dispatched",
    "review.received",
    "milestone.advanced",
    "tool.denied",
  ]) {
    if (!demo.eventTypes.includes(required)) failures.push(`${label}: missing event ${required}`);
  }
  return failures;
}

const args = parseArgs(process.argv.slice(2));
const darwinRaw = await readJson(args.darwin);
const linuxRaw = await readJson(args.linux);
const darwin = checkPlatform(darwinRaw, "darwin");
const linux = checkPlatform(linuxRaw, "linux");
const failures: string[] = [];

if (darwin.platform !== "darwin") failures.push("Darwin input did not come from Darwin");
if (linux.platform !== "linux") failures.push("Linux input did not come from Linux");
if (darwin.executionProfile !== "darwin-local") failures.push("Darwin profile is not darwin-local");
if (linux.executionProfile !== "native-linux") failures.push("Linux profile is not native-linux");
if (darwin.sourceDigest !== linux.sourceDigest) failures.push("source digests differ");
for (const platform of [darwin, linux]) {
  if (platform.typecheck !== 0) failures.push(`${platform.platform}: typecheck failed`);
  if (!platform.testsSuccess || platform.testsFailed !== 0) failures.push(`${platform.platform}: tests failed`);
  if (platform.testsPassed < 1) failures.push(`${platform.platform}: no executed tests`);
  failures.push(...assertDemo(platform.demo, platform.platform));
}
if (JSON.stringify(darwin.demo.eventTypes) !== JSON.stringify(linux.demo.eventTypes)) {
  failures.push("protected demo event traces differ");
}

const linuxVitest = await readJson(join(dirname(args.linux), "vitest.json"));
const testResults = Array.isArray(linuxVitest.testResults) ? linuxVitest.testResults : [];
const assertions = testResults.flatMap((result) => {
  const recordResult = record(result, "vitest.testResults[]");
  return Array.isArray(recordResult.assertionResults)
    ? recordResult.assertionResults
    : [];
});
const c0914 = assertions.filter((result) => {
  const item = record(result, "vitest.assertion");
  return String(item.fullName ?? "").includes("C09-14") && String(item.fullName ?? "").includes("Linux");
});
const c0914Passed = c0914.length > 0 && c0914.every((result) =>
  record(result, "C09-14 assertion").status === "passed",
);
if (!c0914Passed) failures.push("C09-14 native Linux tests are missing or did not all pass");

const output: Json = {
  comparedAt: new Date().toISOString(),
  darwin: {
    file: relative(process.cwd(), args.darwin),
    platform: darwin.platform,
    executionProfile: darwin.executionProfile,
    node: darwin.node,
    arch: darwin.arch,
    sourceDigest: darwin.sourceDigest,
    tests: {
      passed: darwin.testsPassed,
      failed: darwin.testsFailed,
      total: darwin.testsTotal,
    },
    demo: {
      eventTypes: darwin.demo.eventTypes,
      veto: darwin.demo.vetoStatus,
      effectEventCount: darwin.demo.effectEventCount,
    },
  },
  linux: {
    file: relative(process.cwd(), args.linux),
    platform: linux.platform,
    executionProfile: linux.executionProfile,
    node: linux.node,
    arch: linux.arch,
    sourceDigest: linux.sourceDigest,
    tests: {
      passed: linux.testsPassed,
      failed: linux.testsFailed,
      total: linux.testsTotal,
    },
    demo: {
      eventTypes: linux.demo.eventTypes,
      veto: linux.demo.vetoStatus,
      effectEventCount: linux.demo.effectEventCount,
    },
  },
  ignoredEphemeralDifferences: [
    "certificate fingerprints",
    "ports",
    "timestamps",
    "task/review IDs",
    "V8 patch version",
  ],
  conformance: {
    "C09-01": failures.length === 0 ? "passed-local-native" : "failed",
    "C09-14": c0914Passed ? "passed-native-linux" : "failed",
  },
  failures,
};

const encoded = `${JSON.stringify(output, null, 2)}\n`;
if (args.output) await writeFile(args.output, encoded);
process.stdout.write(encoded);
if (failures.length > 0) process.exitCode = 1;
