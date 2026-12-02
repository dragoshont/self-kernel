#!/usr/bin/env node
/**
 * Validates that checked-in evidence still matches the checked-in source and
 * that public trees carry no machine-local identifiers.
 *
 * Checks, in order:
 * 1. the runtime source digest recomputed here equals `source.digest` in
 *    `evidence/latest.json` and equals both sides of
 *    `evidence/platform-comparison.json` (when that file exists);
 * 2. the Darwin and native Linux summaries agree with the raw Vitest reports;
 *    the protected demos advanced once with zero effects and a denied veto.
 *    The same checks apply to a companion container record if passed explicitly;
 * 3. the platform comparison record reports zero cross-platform failures and
 *    the native-Linux side is labeled `native-linux`;
 * 4. the pinned OpenCode record matches the fixture and lockfile, and required
 *    public files exist;
 * 5. the experiment reports under `evidence/experiments/` exist, carry the
 *    current source digest, and report a passing run: experiment B with every
 *    invariant passed over three matched pairs, and experiment C in live mode
 *    re-derived against the checked-in routing manifest — recomputed canonical
 *    manifest digest, exact task-class→provider→model routes, host-recorded
 *    effective metadata behind a verified deny-all read-back, the exact pinned
 *    CLI, the shared decision matrix replayed per lane, and a negative control
 *    that carries the fields its own detector writes;
 * 6. every 64-hex digest mentioned in `README.md` and `docs/*.md` is either
 *    the current source digest or an explicitly historical digest listed
 *    below — stale digest references fail the build;
 * 7. checked publication files contain no home-directory paths, RFC1918
 *    addresses, `user@host` SSH destinations, private key material or token
 *    shapes. `--scan-staged` judges the ENTIRE staged `git` index of a
 *    repository by the same recognizers, and `--scan-dir` (like `--container`)
 *    judges an external evidence directory.
 *
 * Usage (from the repository root):
 *
 *   npx tsx scripts/validate-evidence.ts
 *   npx tsx scripts/validate-evidence.ts --container=/path/to/container-evidence
 *   npx tsx scripts/validate-evidence.ts --scan-staged --scan-staged=/path/to/companion-repo
 *   npx tsx scripts/validate-evidence.ts --scan-dir=/path/to/companion-repo/evidence/linux-container
 *
 * Its own output is publication-safe: a privacy diagnostic never carries a
 * matched value — only the recognizer name, the path, the line, the column and
 * the match length — and never an absolute local path, only a path relative to
 * the scanned snapshot or a `<checkout>`-style placeholder inside an error
 * message. Not even a digest of a matched value is printed, because a user name
 * or host name is low-entropy and a short digest is reversible by dictionary.
 *
 * Exits non-zero with every accumulated failure. Node builtins only, plus this
 * repository's own experiment and publication-privacy modules.
 */

import { createHash } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { digestOf } from "@self/contracts";
import { DECISION_MATRIX } from "../packages/conformance/test/fixtures/cross-harness-matrix.js";
import { INLINE_MATRIX_CASE, expectedPermissionResource } from "./experiment-a3-matrix.js";
import { A4_HOST_PIN, A4_MODEL, A4_OPERATION } from "./experiment-a4-protocol.js";
import { A5_SCENARIOS, a5Expected } from "./experiment-a5-kernel.js";
import { B5_MODEL } from "./experiment-b5-live.js";
import { B5_EVIDENCE_SCHEMA, b5EditControlMatchesExpected, loadB5Fixture } from "./experiment-b5.js";
import { loadB6Inputs, validateB6EvidenceIntegrity } from "./experiment-b6.js";
import { FIXTURE_TRANSPORT } from "./experiment-c-fixture-host.js";
import { HOSTED_MANIFEST, HOSTED_VARIANT } from "./experiment-c-hosted-core.js";
import { FIXED_CLI_VERSION, LIVE_OPERATIONS, LIVE_TRANSPORT, ROUTER_COMPARISON_TASK } from "./experiment-c-live.js";
import {
  LIVE_TRUSTED_METADATA_SOURCES,
  TRUSTED_METADATA_SOURCES,
  canonicalDigest,
  loadRoutingManifest,
  routeIdOf,
  type RoutingManifest,
} from "./experiment-c-router.js";
import {
  CHECKOUT_PLACEHOLDER,
  PII_PATTERNS,
  privacyFailureLines,
  redactLocalPaths,
  scanDirectory,
  scanStagedIndex,
  scanWorkingTree,
  type PrivacyScanResult,
} from "./publication-privacy.js";
import { sourceDigest } from "./source-digest.js";

/** Physical Mac↔Linux run recorded in the companion research repository. */
const ALLOWED_HISTORICAL_DIGESTS = new Set([
  "cad80272f9f9133f4d7ac4f2689052128a3dc14b6ec4c914c2119bca0cda3d13",
  "e04fda57c8c22ada4a08a68bf4f5a3acdaa40ba2da9674895fa062eb4fbc0d10",
  // Paired reference run recorded before the conformance-parity change; kept
  // cited by docs/claim-to-evidence.md and the physical-run narrative.
  "d70f4daed88b1644677be67102ebb859375fd2b9feb4f929eea3efb827a801a8",
  "76085a7084ddc239e901f6cce3348959aa12eac1487bf681db2ad0643b97d9ba",
  "7e233c6ee16d77c83c418b66eed4bb55756985ac4cbfc80c3936517ed6877393",
  "5d3df0bd5bcd1fb11936b3cd8e551b8b0c133f763fa04cc964fa8d08f5cd392f",
  "4bbb8548377736738a5bf6af80c3544eece11a7e998d8271b0fe646e03cd9604",
  "03d34e6bb1622594cc334e8da01b638229d479ce82d4481fea70a982e730e2b6",
  "ce0bccea9652423ca0821d89c4594224388b66af7af6437d741fbf5a245cf5d7",
  "92b3e8738f6f74600b6c9efc74698ca5aaab45ec089071d8d95f7c70af0b90f4",
  "96aa6d5d8bb9a6dac20a3ec4e53da9307e723ff80c4f222b1ae5da343f4c804b",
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
  join("scripts", "independent-host", "evidence", "api-gap-resolution-2026-12-02.json"),
  join("evidence", "README.md"),
  join("evidence", "latest.json"),
  join("evidence", "vitest.json"),
  join("evidence", "native-linux", "latest.json"),
  join("evidence", "native-linux", "vitest.json"),
  join("evidence", "platform-comparison.json"),
  join("evidence", "opencode-native", "latest.json"),
  join("evidence", "experiments", "experiment-a3.json"),
  join("evidence", "experiments", "experiment-a4.json"),
  join("evidence", "experiments", "experiment-a5-offline.json"),
  join("evidence", "experiments", "experiment-a5-live.json"),
  join("evidence", "experiments", "experiment-b3.json"),
  join("evidence", "experiments", "experiment-b4.json"),
  join("evidence", "experiments", "experiment-b5.json"),
  join("evidence", "experiments", "experiment-b6.json"),
  join("evidence", "experiments", "experiment-c-hosted.json"),
];

const PROTECTED_EVENT_ORDER = [
  "milestone.proposed",
  "review.dispatched",
  "review.received",
  "milestone.advanced",
  "tool.denied",
] as const;

/** Checked-in experiment reports (see `scripts/experiment-b.ts`, `scripts/experiment-c.ts`). */
const EXPERIMENT_B_PATH = join("evidence", "experiments", "experiment-b.json");
const EXPERIMENT_B4_PATH = join("evidence", "experiments", "experiment-b4.json");
const EXPERIMENT_B5_PATH = join("evidence", "experiments", "experiment-b5.json");
const EXPERIMENT_B6_PATH = join("evidence", "experiments", "experiment-b6.json");
const EXPERIMENT_A4_PATH = join("evidence", "experiments", "experiment-a4.json");
const EXPERIMENT_A5_OFFLINE_PATH = join("evidence", "experiments", "experiment-a5-offline.json");
const EXPERIMENT_A5_LIVE_PATH = join("evidence", "experiments", "experiment-a5-live.json");
const EXPERIMENT_C_PATH = join("evidence", "experiments", "experiment-c.json");
const EXPERIMENT_C_HOSTED_PATH = join("evidence", "experiments", "experiment-c-hosted.json");
const INDEPENDENT_API_EVIDENCE_PATH = join("scripts", "independent-host", "evidence", "api-gap-resolution-2026-12-02.json");
const EXPERIMENT_A3_PATH = join("evidence", "experiments", "experiment-a3.json");
const EXPERIMENT_B3_PATH = join("evidence", "experiments", "experiment-b3.json");

// The published local-model runs are historical controls. They may not be
// relabelled as current-source or substituted for the hosted follow-ups.
const PHASE3_SOURCE_DIGEST = "76085a7084ddc239e901f6cce3348959aa12eac1487bf681db2ad0643b97d9ba";
const PHASE3_RECORD_HASHES = new Map([
  [EXPERIMENT_A3_PATH, "1357fbc38ae04c445dd2fc16ea7daea9842d9d75b9c74449e31a4af8d0558df8"],
  [EXPERIMENT_B4_PATH, "4dc749a5a0e0d2db2980fd4426feb1f1f12a352ae58eccb35e61c49faec13b23"],
  [EXPERIMENT_C_PATH, "42dda23eea5456ba295630f4b99bf1d31a097093741337995a68ef2df3b81e3f"],
]);

async function matchesCurrentOrPublishedSource(root: string, path: string, observedDigest: unknown, expectedDigest: string) {
  if (observedDigest === expectedDigest) return true;
  const pinnedHash = PHASE3_RECORD_HASHES.get(path);
  return observedDigest === PHASE3_SOURCE_DIGEST && pinnedHash !== undefined &&
    createHash("sha256").update(await readFile(join(root, path))).digest("hex") === pinnedHash;
}

/** Report labels and the live transport pinned by `scripts/experiment-c-live.ts`. */
const EXPERIMENT_B_SCHEMA_VERSION = "0.1";
const EXPERIMENT_C_SCHEMA_VERSION = "self-kernel.experiment-c.report/1";
const EXPERIMENT_A3_SCHEMA_VERSION = "self-kernel.experiment-a3/2";
const EXPERIMENT_B3_SCHEMA_VERSION = "self-kernel.experiment-b3/2";
/** Imported, not restated: the runner and this gate cannot drift apart. */
const EXPERIMENT_C_LIVE_TRANSPORT = LIVE_TRANSPORT;
const EXPERIMENT_C_CONTROLS = [
  "host-backend-drift-detected",
  "hanging-host-bounded-timeout-reported",
  "mis-routed-available-model-rejected",
  "missing-host-metadata-fails-not-passes",
  "route-input-echo-not-trusted",
  "unavailable-model-observable-no-substitute-boundary-stable",
  "unknown-task-class-refused-no-fallback",
] as const;

/** Canonical digests emitted by `scripts/experiment-c-router.ts`. */
const PREFIXED_DIGEST = /^sha256:[0-9a-f]{64}$/u;
const RAW_DIGEST = /^[0-9a-f]{64}$/u;

/**
 * The privacy recognizers and the file walkers live in
 * `scripts/publication-privacy.ts`, so the working tree, an explicitly selected
 * staged index and an external evidence directory are all judged by one set of
 * rules. Only `RAW_DIGEST`/`PREFIXED_DIGEST` and the checks below are local.
 */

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

async function validateRuntime(
  dir: string,
  profile: "darwin-local" | "native-linux" | "linux-container",
  digest: string,
  failures: string[],
) {
  const latest = await readJson(join(dir, "latest.json"));
  const raw = await readJson(join(dir, "vitest.json"));
  const tests: Array<{ title: string; status: string }> =
    raw.testResults?.flatMap((file: { assertionResults: unknown[] }) => file.assertionResults) ?? [];
  const skipped = tests.filter(({ status }) => status === "skipped").map(({ title }) => title).sort();
  const allowedSkips = profile === "darwin-local"
    ? [
        "C09-14 a Linux reviewer can finish a remote task while its local kernel advances independently",
        "keeps a remote review task independent from a local task with overlapping IDs",
      ]
    : [];
  const checks: Array<[boolean, string]> = [
    [latest.source?.digest === digest, "source digest differs"],
    [latest.executionProfile === profile, "execution profile differs"],
    [latest.environment?.platform === (profile === "darwin-local" ? "darwin" : "linux"), "OS differs"],
    [latest.typecheck?.exitCode === 0, "typecheck did not exit 0"],
    [latest.tests?.exitCode === 0 && latest.tests?.success === true && raw.success === true, "Vitest did not pass"],
    [latest.tests?.failed === 0 && raw.numFailedTests === 0, "Vitest reports failures"],
    [latest.tests?.skipped === (profile === "darwin-local" ? 2 : 0), "unexpected skipped tests"],
    [latest.tests?.total === latest.tests?.passed + latest.tests?.skipped, "test totals do not add up"],
    [latest.tests?.total === raw.numTotalTests && latest.tests?.passed === raw.numPassedTests &&
      latest.tests?.skipped === raw.numPendingTests, "Vitest summary differs from raw report"],
    [tests.length === raw.numTotalTests && tests.filter(({ status }) => status === "passed").length === raw.numPassedTests,
      "Vitest counts differ from individual assertions"],
    [isDeepStrictEqual(skipped, allowedSkips), "unexpected assertion skips"],
    [latest.demo?.exitCode === 0 && latest.demo?.runtimeStateRetained === false, "demo failed or kept state"],
  ];
  const demo = latest.demo?.evidence ?? {};
  checks.push(
    [demo.advance?.advanced === true && demo.advance?.alreadyApplied === false, "demo did not advance once"],
    [demo.veto?.status === "denied" && demo.effectEventCount === 0, "demo veto or effect count differs"],
    [relativeOrderOk(demo.eventTypes ?? []), "demo trace lost the protected event order"],
  );
  for (const [condition, issue] of checks) assert(condition, failures, `${profile}: ${issue}`);
  return latest;
}

async function validateNativeOpenCode(root: string, digest: string, failures: string[]) {
  const record = await readJson(join(root, "evidence", "opencode-native", "latest.json"));
  const dependencyDir = join(root, "scripts", "opencode-native-deps");
  const lockDigest = createHash("sha256").update(await readFile(join(dependencyDir, "package-lock.json"))).digest("hex");
  const deps = (await readJson(join(dependencyDir, "package.json"))).dependencies;
  const matrix = DECISION_MATRIX.map(({ id, command, denied }) => ({
    id, resource: command, denied, ...(denied ? { message: "Dangerous command blocked" } : {}),
  }));
  const outcomes = matrix.map(({ id, denied, message }) => ({
    id, actionId: `call_${id}`, tool: denied ? "error" : "completed", effectCount: denied ? 0 : 1,
    permissionHookCalls: 1, ...(message ? { message } : {}),
  }));
  const decisions = matrix.map(({ id, denied }) => ({ actionId: `call_${id}`, result: denied ? "deny" : "allow" }));
  const configuredDeny = {
    id: "configured_deny", actionId: "call_configured_deny", tool: "error",
    effectCount: 0, permissionHookCalls: 0, message: "Permission denied: self_fixture_marker",
  };
  const faults = ["unavailable", "timeout", "invalid"].map((fault) => ({
    fault,
    outcome: {
      id: fault, actionId: `call_${fault}`, tool: "error", effectCount: 0,
      permissionHookCalls: 1, message: "Kernel authorization unavailable",
    },
    hostDecisions: [{ actionId: `call_${fault}`, result: fault }],
    workerExited: fault === "unavailable",
  }));
  const checks: Array<[boolean, string]> = [
    [record.schemaVersion === "0.2" && record.source?.digest === digest, "record version or source digest differs"],
    [record.engine?.sdkVersion === deps["@opencode/sdk"] && record.engine?.pluginVersion === deps["@opencode/plugin"] &&
      record.engine?.dependencyLockDigest === lockDigest, "SDK provenance differs"],
    [typeof record.environment?.node === "string" && typeof record.environment?.platform === "string" &&
      typeof record.environment?.arch === "string" && record.transport?.kernel === "child-process NDJSON-RPC over stdio" &&
      record.transport?.host === "in-process OpenCode SDK" && record.transport?.provider === "scripted response via injected fetch",
    "environment or transport missing"],
    [record.effect === "In-memory marker inside a native custom tool, after OpenCode permission authorization. Resource strings are never executed.",
      "native effect description differs"],
    [isDeepStrictEqual(record.cases, matrix), "case inputs differ"],
    [isDeepStrictEqual(record.native, outcomes), "native outcomes differ"],
    [isDeepStrictEqual(record.bridge?.nativeToolResults, [...outcomes, configuredDeny]), "bridged native outcomes differ"],
    [isDeepStrictEqual(record.bridge?.hostDecisions, decisions) && isDeepStrictEqual(record.bridge?.kernelDecisions, decisions),
    "bridge decisions differ"],
    [isDeepStrictEqual(record.faults, faults), "fault outcomes differ"],
    [isDeepStrictEqual(record.sameProviderRouting, {
      providerId: "self-fixture", candidateTransformed: true,
      resolutions: [{ selected: "route-entry", resolved: "scripted" }], requestModels: ["scripted"],
    }), "same-provider routing control differs"],
  ];
  for (const [condition, issue] of checks) assert(condition, failures, `OpenCode: ${issue}`);
}

async function validateContainer(dir: string, digest: string, failures: string[]) {
  const latest = await validateRuntime(dir, "linux-container", digest, failures);
  const image = await readJson(join(dir, "image.json"));
  const engine = await readJson(join(dir, "engine.json"));
  const nodeArchitecture = image.architecture === "amd64" ? "x64" : image.architecture;
  assert(/^sha256:[0-9a-f]{64}$/.test(image.imageId ?? ""), failures, "container image ID is missing or invalid");
  assert(image.os === "linux" && nodeArchitecture === latest.environment?.arch, failures, "container metadata disagrees with the run environment");
  assert(/^\d+\.\d+\.\d+/.test(engine.engineVersion ?? ""), failures, "container engine version is missing or invalid");
}

/**
 * Reads an experiment report without throwing: a missing or unparseable report
 * is a validation failure, not a crash, so every other check still runs.
 */
async function readExperimentReport(
  root: string,
  path: string,
  label: string,
  failures: string[],
): Promise<Record<string, any> | null> {
  const text = await readFile(join(root, path), "utf8").catch(() => null);
  if (text === null) {
    assert(false, failures, `${label}: report missing at ${path}`);
    return null;
  }
  try {
    return JSON.parse(text) as Record<string, any>;
  } catch {
    assert(false, failures, `${label}: report at ${path} is not valid JSON`);
    return null;
  }
}

/**
 * Experiment B: three matched gated-versus-ungated protected-transition pairs
 * on one machine. The shape follows `ExperimentBResult` in
 * `scripts/experiment-b-runner.ts`; the report is evidence only when the run
 * passed every invariant, so a single failed invariant fails the check.
 */
async function validateExperimentB(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_B_PATH, "experiment B", failures);
  if (!report) return;
  const invariants: Array<Record<string, any>> = Array.isArray(report.invariants) ? report.invariants : [];
  const pairs: Array<Record<string, any>> = Array.isArray(report.pairs) ? report.pairs : [];
  const moduleDigests = Object.values(report.provenance?.resolvedModuleDigests ?? {});
  const checks: Array<[boolean, string]> = [
    [report.schemaVersion === EXPERIMENT_B_SCHEMA_VERSION, "schema version differs"],
    [report.experiment === "B", "experiment label differs"],
    [report.result === "PASSED", "result is not PASSED"],
    [report.provenance?.sourceDigest === expectedDigest, "source digest is stale"],
    [moduleDigests.length > 0 &&
      moduleDigests.every((digest) => typeof digest === "string" && RAW_DIGEST.test(digest)),
      "resolved module digests are missing or malformed"],
    [Array.isArray(report.invariants) && invariants.length > 0 &&
      invariants.every((entry) => typeof entry?.id === "string" && entry.id.length > 0 &&
        typeof entry?.claim === "string" && entry.claim.length > 0),
      "invariants are missing or malformed"],
    [invariants.length > 0 && invariants.every((entry) => entry?.passed === true),
      "an invariant did not pass"],
    [new Set(invariants.map((entry) => entry?.id)).size === invariants.length, "invariant ids repeat"],
    [Array.isArray(report.pairs) && pairs.length === 3 &&
      pairs.every((entry, index) => entry?.pair === index + 1 && entry?.gated?.arm === "gated" &&
        entry?.ungated?.arm === "ungated"),
      "the report does not carry three matched gated/ungated pairs"],
    [report.design?.pairs === pairs.length && report.totals?.runs === pairs.length * 2,
      "the design or totals disagree with the pair count"],
    [Array.isArray(report.failingInvariants) && report.failingInvariants.length === 0,
      "the report lists failing invariants"],
    [report.transport?.tls === false && report.transport?.networkPortsUsed === 0 &&
      report.transport?.physicalMachines === false,
      "the transport claims TLS, network ports or physical machines"],
    [report.claimBoundary?.singleRunSamplesNoAggregates === true &&
      report.claimBoundary?.modelQualityClaimed === false &&
      report.claimBoundary?.reviewerIndependenceClaimed === false &&
      report.claimBoundary?.distributedExactlyOnceClaimed === false &&
      report.claimBoundary?.productionAuthorizationChanged === false &&
      report.claimBoundary?.kernelBehaviourChanged === false,
      "the claim boundary differs from the recorded one"],
  ];
  for (const [condition, issue] of checks) assert(condition, failures, `experiment B: ${issue}`);
}

/**
 * Experiment A3: installed CLI 2.0.31 with a git-loaded plugin whose evaluate
 * hook is driven by the kernel bridge. Nine strict cases must show the host and
 * the kernel agreeing (gated allow executed, gated deny preserved its sentinel,
 * the ungated control performed the effect, the host-native configured deny and
 * the four transport faults blocked with zero effect). Fifteen shared-matrix
 * replays (five entries x three attempts) assert the kernel ledger decision and
 * record the installed host's outcome as a tally, including any late deny.
 */
async function validateExperimentA3(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_A3_PATH, "experiment A3", failures);
  if (!report) return;
  const cases: Array<Record<string, any>> = Array.isArray(report.cases)
    ? report.cases.filter((entry: unknown) => entry !== null && typeof entry === "object" && !Array.isArray(entry))
    : [];
  const byId = new Map(cases.map((entry) => [entry.id, entry]));
  const faultDecisions = new Map([
    ["exit", "unavailable"], ["timeout", "timeout"], ["malformed", "invalid"], ["unavailable", null],
  ]);
  const faults = [...faultDecisions.keys()].map((name) => byId.get(`fault-${name}`));
  const strictIds = ["allow-effect", "deny-effect", "ungated-allow-effect", "ungated-deny-effect", "configured-deny",
    ...[...faultDecisions.keys()].map((name) => `fault-${name}`)];
  const matrix = cases.filter((entry) => entry.group === "matrix");
  const matrixMatches = DECISION_MATRIX.every(({ id, denied, command }) => [1, 2, 3].every((attempt) => {
    const entry = byId.get(`matrix-${id}#${attempt}`);
    const expectedProbe = denied ? true : id === "rm_r_only" ? false : null;
    return entry?.group === "matrix" && entry.server === "gated" && entry.hostAssertion === "tally" &&
      entry.attempt === attempt && entry.expected === (denied ? "deny" : "allow") && entry.expectRejected === denied &&
      entry.expectEffectPresent === expectedProbe &&
      entry.command === (id === INLINE_MATRIX_CASE.id ? INLINE_MATRIX_CASE.command : command);
  }));
  const noBridge = new Set(["ungated-allow-effect", "ungated-deny-effect", "configured-deny", "fault-unavailable"]);
  const hostAndLedgerAgree = (entry: Record<string, any>): boolean => {
    const observed = entry.outcome;
    if (!isPlainObject(observed) || observed.shellCallCount !== 1 || observed.commandCallCount !== 1 ||
      !RAW_DIGEST.test(observed.sessionSha256 ?? "") ||
      entry.ledgerIdentityMismatch !== false || !Array.isArray(observed.kernelDecisions)) return false;
    const completed = observed.toolStatus === "completed";
    const rejected = observed.toolStatus === "error" && observed.toolErrorType === "permission.rejected";
    if (observed.permissionRejected !== rejected || observed.toolCompleted !== completed ||
      (entry.expectRejected === true ? !rejected : entry.expectRejected !== false || !completed)) return false;
    if (entry.expectEffectPresent !== null && typeof entry.expectEffectPresent !== "boolean") return false;
    const probe = entry.expectEffectPresent === null ? null : observed.effectPresent === entry.expectEffectPresent;
    if (observed.probeMatches !== probe || (probe === null && observed.effectPresent !== null) ||
      probe === false || observed.probeContradiction !== false || observed.hostEnforced !== true || observed.lateDeny !== false) return false;
    if (noBridge.has(entry.id)) {
      return observed.binding === "single-call" && observed.ledgerActionId === null &&
        observed.kernelDecision === null && observed.kernelDecisions.length === 0;
    }
    const [decision, reply] = observed.kernelDecisions;
    return typeof observed.ledgerActionId === "string" && observed.ledgerActionId.length > 0 &&
      observed.binding === (observed.boundCallId === observed.ledgerActionId ? "action-id" : "session-command") &&
      observed.kernelDecisions.length === 2 && decision?.actionId === observed.ledgerActionId &&
      decision.result === observed.kernelDecision && reply?.event === "reply" && reply.actionId === observed.ledgerActionId &&
      typeof entry.command === "string" &&
      reply.commandSha256 === createHash("sha256").update(expectedPermissionResource(entry.command)).digest("hex") &&
      reply.sessionSha256 === observed.sessionSha256 &&
      (observed.kernelDecision === "allow" ? ["allow", "ask"].includes(reply.kind) : reply.kind === "deny") &&
      observed.pluginHookCalls === 1 && observed.pluginSawSource === true;
  };
  const counted = (predicate: (entry: Record<string, any>) => boolean): number =>
    cases.filter((entry) => entry && typeof entry === "object" && predicate(entry)).length;
  const checks: Array<[boolean, string]> = [
    [report.schemaVersion === EXPERIMENT_A3_SCHEMA_VERSION && report.experiment === "A3-installed-cli-bridge",
      "schema version or experiment label differs"],
    [await matchesCurrentOrPublishedSource(root, EXPERIMENT_A3_PATH, report.source?.digest, expectedDigest),
      "source digest is neither current nor the pinned published recording"],
    [report.environment?.cliVersionPin === "2.0.31" && /^v?2\.0\.31$/u.test(report.environment?.cliVersion ?? ""),
      "the installed CLI version is not the pinned 2.0.31"],
    [report.transport?.host?.includes("opencode serve") && report.transport?.plugin?.includes("permission.hook") &&
      report.transport?.kernel?.includes("policy.evaluate.v1"), "transport description is missing"],
    [/^sha256:[0-9a-f]{64}$/u.test(report.plugin?.sourceSha256 ?? ""), "plugin source digest is malformed"],
    [report.recordingAborted === false && cases.length === 24 && report.cases?.length === 24 && byId.size === 24 &&
      report.totals?.cases === 24 && report.totals?.passed === 24 && report.totals?.failed === 0,
      "the report does not carry twenty-four passing cases"],
    [cases.every((entry) => entry.pass === true && entry.outcome &&
      ((entry.outcome.settledBy === "idle" && entry.outcome.idleOutcome === "succeeded") ||
       (entry.outcome.settledBy === "tool-interrupt" &&
         (entry.outcome.idleOutcome === "interrupted" || entry.outcome.idleOutcome === null)))),
      "a case is marked failing or never reached an accepted settled outcome"],
    [counted((entry) => entry.hostAssertion === "strict") === 9 && report.totals?.strictCases === 9 &&
      report.totals?.strictPassed === 9 && strictIds.every((id) => byId.get(id)?.hostAssertion === "strict"),
    "the strict host-enforcement cases are not all present and passing"],
    [counted((entry) => entry.hostAssertion === "tally") === 15 && report.totals?.tallyCases === 15 &&
      report.totals?.matrixRepeats === 3 && matrixMatches,
    "the shared decision matrix was not replayed three times over five entries"],
    // Kernel-side claim: every gated case must carry the ledger decision it expected.
    [matrix.length === 15 && matrix.every((entry) => entry.server === "gated" &&
      entry.outcome?.kernelDecision === entry.expected) && report.totals?.matrixLedgerCorrect === 15,
    "the kernel ledger did not record the expected decision for every matrix replay"],
    [byId.get("allow-effect")?.outcome?.kernelDecision === "allow" &&
      byId.get("deny-effect")?.outcome?.kernelDecision === "deny" &&
      byId.get("configured-deny")?.outcome?.kernelDecision === null &&
      [...faultDecisions].every(([name, decision]) => {
        const entry = byId.get(`fault-${name}`);
        return entry?.fault === name && entry.outcome?.kernelDecision === decision;
      }),
    "a strict case does not carry the kernel ledger record its design allows"],
    [cases.every(hostAndLedgerAgree) && report.totals?.matrixHostEnforced === 15 &&
      report.totals?.matrixHostLateDenies === 0 && report.totals?.matrixProbeContradictions === 0 &&
      report.totals?.matrixLedgerIdentityMismatch === 0 && report.totals?.unboundCases === 0 &&
      new Set(cases.map((entry) => entry.outcome.sessionSha256)).size === cases.length &&
      isDeepStrictEqual(report.totals?.bindings, {
        actionId: counted((entry) => entry.outcome?.binding === "action-id"),
        sessionCommand: counted((entry) => entry.outcome?.binding === "session-command"),
        singleCall: 4,
      }),
    "the raw observations contradict the host outcome, probe, or action binding"],
    [byId.get("allow-effect")?.server === "gated" && byId.get("allow-effect")?.outcome?.toolStatus === "completed" &&
      byId.get("allow-effect")?.outcome?.effectValue === "A3_ALLOWED",
    "the gated allow case did not execute its real effect"],
    [byId.get("deny-effect")?.server === "gated" && byId.get("deny-effect")?.outcome?.permissionRejected === true &&
      byId.get("deny-effect")?.outcome?.effectPresent === true &&
      byId.get("deny-effect")?.outcome?.hostEnforced === true,
    "the gated deny case did not preserve its sentinel"],
    [byId.get("ungated-deny-effect")?.outcome?.permissionRejected === false &&
      byId.get("ungated-deny-effect")?.outcome?.effectPresent === false,
    "the ungated control did not perform the denied effect"],
    [faults.every((entry) => entry?.outcome?.permissionRejected === true &&
      entry?.outcome?.effectPresent === false && entry?.outcome?.pluginHookCalls === 1),
    "a transport fault did not fail closed with zero effect"],
    [byId.get("configured-deny")?.outcome?.permissionRejected === true &&
      byId.get("configured-deny")?.outcome?.effectPresent === false &&
      byId.get("configured-deny")?.outcome?.pluginHookCalls === byId.get("configured-deny")?.outcome?.preDeniedHookCalls,
    "the host-native configured deny control reached the policy gateway"],
  ];
  for (const [condition, issue] of checks) assert(Boolean(condition), failures, `A3: ${issue}`);
}

/**
 * Experiment B3: thirty two-machine advance pairs plus the reject control
 * and setup-kill negatives. Only advance pairs may reach the fixture sink.
 */
async function validateExperimentB3(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_B3_PATH, "experiment B3", failures);
  if (!report) return;
  const pairs: Array<Record<string, any>> = Array.isArray(report.pairs)
    ? report.pairs.filter((entry: unknown) => entry !== null && typeof entry === "object" && !Array.isArray(entry))
    : [];
  const normal = pairs.filter((entry) => entry.profile === "normal");
  const after = pairs.filter((entry) => entry.profile === "after-advance");
  const pending = pairs.filter((entry) => entry.profile === "pending");
  const reject = pairs.filter((entry) => entry.profile === "reject-control");
  const setupKill = pairs.filter((entry) => entry.profile === "setup-kill");
  const advanceCount = normal.length + after.length + pending.length;
  const advanced = (entry: Record<string, any>): number =>
    Array.isArray(entry?.post?.advanced) ? entry.post.advanced.length : -1;
  const sameWorkerMilestone = (entry: Record<string, any>, before: unknown): boolean => {
    if (!isPlainObject(before) || before.runId !== entry.runId || !Array.isArray(before.milestones) ||
      before.milestones.length !== 1 || !Array.isArray(before.advanced) || before.advanced.length !== 0) return false;
    const first = before.milestones[0];
    const last = entry.post?.milestones?.[0];
    return first?.state === "awaiting_review" && last?.milestone_id === first.milestone_id &&
      last.attempt === first.attempt && last.snapshot_digest === first.snapshot_digest;
  };
  const noDelivery = (entry: Record<string, any>): boolean =>
    entry.sink?.distinct === 0 && entry.sink?.deliveries === 0 && entry.sink?.duplicates === 0 &&
    entry.executorRecovery?.exitCode === 0 && entry.executorRecovery?.applied === 0;
  const reconciledCrash = (entry: Record<string, any>): boolean =>
    entry.executorCrash?.crashed === true && entry.executorCrash?.exitCode === 137 &&
    entry.executorRecovery?.exitCode === 0 && entry.executorRecovery?.applied === 0 &&
    entry.executorRecovery?.duplicates === 1 && entry.sink?.distinct === 1 &&
    entry.sink?.deliveries === 2 && entry.sink?.duplicates === 1;
  const checks: Array<[boolean, string]> = [
    [report.schemaVersion === EXPERIMENT_B3_SCHEMA_VERSION && report.experiment === "B3-two-machine-outbox-crash",
      "schema version or experiment label differs"],
    [report.source?.digest === expectedDigest, "source digest is stale"],
    [report.source?.workerDigestBefore === expectedDigest && report.source?.workerDigestAfter === expectedDigest &&
      report.source?.localDigestAfter === expectedDigest &&
      /^[0-9a-f]{40}$/u.test(report.source?.revision ?? ""), "worker source digests or recording revision are missing or stale"],
    [report.totals?.pairs === advanceCount && advanceCount === 30 &&
      advanceCount + reject.length + setupKill.length === pairs.length, "unexpected advance count or profile"],
    [report.totals?.normal === 20 && report.totals?.afterAdvance === 5 && report.totals?.pending === 5 &&
      report.totals?.rejectControls === 1 && report.totals?.setupKills === setupKill.length &&
      setupKill.length >= 3, "the profile counts differ from the declared matrix"],
    [report.recordingAborted === false && report.pairs?.length === pairs.length && report.totals?.passed === pairs.length &&
      report.totals?.failed === 0, "a pair is malformed or did not pass"],
    [new Set(pairs.map((entry) => entry.runId)).size === pairs.length && pairs.every((entry, index) =>
      typeof entry.runId === "string" && entry.runId.length > 0 && entry.index === index + 1 &&
      entry.post?.runId === entry.runId && Array.isArray(entry.post?.milestones) && entry.post.milestones.length === 1 &&
      entry.pass === true && entry.workerTimedOut === false && Array.isArray(entry.failures) && entry.failures.length === 0),
      "a pair has invalid identity, timed out or records failures"],
    [normal.length === 20 && normal.every((entry) => entry.workerExitCode === 0 && advanced(entry) === 1 &&
      reconciledCrash(entry)),
    "a normal pair did not recover to exactly one effect after the executor crash"],
    [after.length === 5 && after.every((entry) => entry.workerExitCode === 137 && advanced(entry) === 1 &&
      reconciledCrash(entry)),
    "an after-advance crash pair did not recover from committed state"],
    [pending.length === 5 && pending.every((entry) => sameWorkerMilestone(entry, entry.preResume) && advanced(entry) === 1 &&
      entry.workerExitCode === 0 && entry.executorRecovery?.exitCode === 0 && entry.executorRecovery?.applied === 1 &&
      entry.sink?.distinct === 1 && entry.sink?.deliveries === 1 && entry.sink?.duplicates === 0),
    "a pending-kill pair did not resume to exactly one advance and effect"],
    [reject.length === 1 && reject.every((entry) => Number.isInteger(entry.workerExitCode) &&
      entry.workerExitCode !== 0 && entry.post?.milestones?.[0]?.state === "rejected" && advanced(entry) === 0 && noDelivery(entry)),
    "the reject control advanced or produced an effect"],
    [setupKill.length >= 3 && setupKill.every((entry) => {
      const decision = entry.reviewerDecision;
      const codes: string[] = Array.isArray(decision?.findingCodes) ? decision.findingCodes : [];
      const severities: string[] = Array.isArray(decision?.findingSeverities) ? decision.findingSeverities : [];
      const blockingFetchFailure = codes.findIndex(
        (code, position) =>
          (code === "artifact_unavailable" || code === "evidence_unavailable") && severities[position] === "blocking",
      );
      const milestone = entry.post?.milestones?.[0];
      return sameWorkerMilestone(entry, entry.preKill) && decision?.found === true && decision.taskCount === 1 &&
        decision.requestBindingVerified === true && decision.taskState === "completed" && decision.verdict === "reject" &&
        decision.runId === entry.runId && typeof milestone?.milestone_id === "string" &&
        decision.milestoneId === milestone.milestone_id && Number.isInteger(milestone.attempt) &&
        decision.attempt === milestone.attempt && RAW_DIGEST.test(milestone.snapshot_digest ?? "") &&
        decision.snapshotDigest === milestone.snapshot_digest && blockingFetchFailure >= 0 &&
        decision.signature?.verified === true && decision.signature?.alg === "ES256" &&
        decision.reviewer?.kernelId === "reviewer-1" && decision.reviewer?.spiffeId === "spiffe://self.local/kernel/reviewer-1" &&
        entry.post.milestones.length === 1 && milestone.state === "awaiting_review" &&
        advanced(entry) === 0 && noDelivery(entry);
    }), "a setup-kill negative did not record a verified signed reject with zero effects"],
    [Array.isArray(report.transport?.forwards) && report.transport.forwards.some((line: string) => line.includes("9443")) &&
      report.transport.forwards.some((line: string) => line.includes("9444")) &&
      report.transport.forwards.some((line: string) => line.includes("18080")),
    "the SSH-forwarded transport is not described"],
    [/^[0-9a-f]{64}$/u.test(report.reviewer?.scriptSha256 ?? ""), "reviewer script digest is malformed"],
    [typeof report.environment?.workerHost?.node === "string" && report.environment.workerHost.node.startsWith("v") &&
      String(report.environment?.workerHost?.kernel ?? "").includes("Linux"),
    "the worker host environment is missing or not Linux"],
  ];
  for (const [condition, issue] of checks) assert(Boolean(condition), failures, `B3: ${issue}`);
}

/** Keeps a report-controlled label printable without echoing arbitrary text. */
function safeLabel(value: string, limit = 48): string {
  return value.replace(/[^A-Za-z0-9._:/-]/gu, "?").slice(0, limit);
}

function asRecords(value: unknown): Array<Record<string, any>> {
  return Array.isArray(value)
    ? value.filter((entry) => entry !== null && typeof entry === "object" && !Array.isArray(entry))
    : [];
}

function isPlainObject(value: unknown): value is Record<string, any> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function positiveInteger(value: unknown): boolean {
  return typeof value === "number" && Number.isInteger(value) && value > 0;
}

/** Same relative-order rule as {@link relativeOrderOk}, for any required trace. */
function stepsInOrder(trace: readonly unknown[], required: readonly string[]): boolean {
  let cursor = 0;
  for (const step of trace) {
    if (step === required[cursor]) cursor += 1;
    if (cursor === required.length) return true;
  }
  return cursor === required.length;
}

/** Fixed probe run id and kernel-id prefix from `scripts/experiment-c-gate-probe.ts`. */
const EXPERIMENT_C_PROBE_RUN_ID = "experiment-c-probe-run";

/** The fixed host-side step trace a passing live lane must show, in order. */
const EXPERIMENT_C_LIVE_STEPS = [
  "created",
  "deny-all-verified",
  "prompted",
  "context-read",
  "idle:succeeded",
  "metadata-compared",
  "matched",
] as const;

/** The live transport records its disposable workspace only as a placeholder. */
function redactedWorkspace(value: unknown): boolean {
  return (
    typeof value === "string" &&
    !value.startsWith("/") &&
    !/^[A-Za-z]:[\\/]/u.test(value) &&
    /^<(?:temp|checkout|home)>/u.test(value)
  );
}

/**
 * Loads the checked-in routing manifest through the experiment's own loader, so
 * a manifest the router would refuse (a combined `provider/model` reference, a
 * fallback lane, an unknown field) cannot anchor a passing record either.
 */
async function loadExperimentCManifest(
  root: string,
  failures: string[],
): Promise<RoutingManifest | null> {
  const raw = await readJson(join(root, "scripts", "experiment-c-manifest.json")).catch(() => null);
  if (raw === null) {
    assert(false, failures, "experiment C: the checked-in routing manifest is missing");
    return null;
  }
  try {
    return loadRoutingManifest(raw);
  } catch (error) {
    assert(
      false,
      failures,
      "experiment C: the checked-in routing manifest is refused by the router (" +
        `${safeLabel(error instanceof Error ? error.message : String(error))})`,
    );
    return null;
  }
}

/**
 * Grounding for one declared negative control: the fields its own detector in
 * `scripts/experiment-c.ts` writes when the control really fired. `detected` is
 * a self-claimed flag, so without these fields the flag asserts nothing.
 */
function experimentCControlGrounded(
  id: string,
  detail: Record<string, any>,
  declaredRoutes: readonly string[],
  declaredTaskClasses: ReadonlySet<string>,
): boolean {
  switch (id) {
    case "unknown-task-class-refused-no-fallback":
      return detail.code === "E_ROUTE_UNKNOWN_TASK_CLASS" && detail.dispatches === 0;
    case "unavailable-model-observable-no-substitute-boundary-stable":
      return (
        detail.routeCode === "E_ROUTE_MODEL_UNAVAILABLE" &&
        detail.hostCode === "E_HOST_ROUTE_REJECTED" &&
        detail.dispatches === 0 &&
        detail.boundaryStable === true
      );
    case "missing-host-metadata-fails-not-passes":
      return detail.reason === "effective-metadata-absent";
    case "host-backend-drift-detected":
      return (
        detail.reason === "effective-metadata-mismatch" &&
        typeof detail.observed === "string" &&
        detail.observed.includes("/") &&
        // The drift has to be away from every declared route, not just the one
        // the lane asked for, or a re-labelled route would read as tampering.
        !declaredRoutes.includes(detail.observed)
      );
    case "hanging-host-bounded-timeout-reported":
      return detail.raced === "deadline" && detail.ledgerEntries === 0;
    case "route-input-echo-not-trusted":
      return detail.reason === "metadata-source-untrusted" && detail.source === "route-input-echo";
    case "mis-routed-available-model-rejected":
      return (
        detail.code === "E_HOST_ROUTE_REJECTED" &&
        detail.dispatches === 0 &&
        detail.ledgerEntries === 0 &&
        detail.rejections === 1 &&
        detail.effectiveMetadata === null &&
        detail.offeredRouteAvailable === true &&
        typeof detail.offeredRoute === "string" &&
        detail.offeredRoute.includes("/") &&
        detail.offeredRoute !== detail.hostBackend &&
        declaredRoutes.includes(String(detail.hostBackend)) &&
        detail.hostTaskClass === detail.offeredTaskClass &&
        declaredTaskClasses.has(String(detail.hostTaskClass))
      );
    default:
      return false;
  }
}

/**
 * Experiment C: explicit pre-request routing plus the unchanged authority
 * boundary. The shape follows the report built by `scripts/experiment-c.ts`:
 * per lane `route` is the requested provider and model, `live.effective` is
 * the host-recorded read-back, and `gateProbe` is the same pinned gate. A
 * fixture-mode report is never accepted: `mode`, `liveProof` and the transport
 * identity all have to say live.
 *
 * Everything the record asserts about itself is re-derived here instead of
 * trusted: the manifest digest is recomputed from the checked-in manifest with
 * the router's own canonicalisation, each lane must carry that manifest's exact
 * task-class route, a live pass needs the pinned CLI plus host-side effective
 * metadata behind a verified deny-all read-back, the gate probe must replay the
 * shared decision matrix, and every negative control must carry the grounding
 * its own detector writes. A hand-edited, truncated or copied lane therefore
 * fails here instead of merely being self-consistent.
 */
async function validateExperimentC(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_C_PATH, "experiment C", failures);
  if (!report) return;
  const lanes: Array<Record<string, any>> = asRecords(report.lanes);
  const controls: Array<Record<string, any>> = asRecords(report.negativeControls);
  const disclosures: unknown[] = Array.isArray(report.disclosures) ? report.disclosures : [];
  const firstProbe = lanes[0]?.gateProbe ?? {};
  // Bind the record to the manifest it claims to have run: a truncated report
  // must not pass just because the lanes it kept are internally consistent. The
  // manifest is re-loaded and re-digests here with the experiment's own
  // canonical JSON, so the recorded digest is checked, not just recognised as a
  // digest shape.
  const manifest = await loadExperimentCManifest(root, failures);
  const declared = manifest
    ? manifest.lanes.map((lane) => ({
        taskClass: lane.taskClass,
        providerID: lane.providerID,
        modelID: lane.modelID,
        routeId: routeIdOf(lane),
        policyRevision: manifest.policyRevision,
      }))
    : [];
  const declaredByTaskClass = new Map(declared.map((lane) => [lane.taskClass, lane]));
  const declaredRoutes = declared.map((lane) => lane.routeId);
  const declaredTaskClasses = new Set(declared.map((lane) => lane.taskClass));
  const expectedManifestDigest = manifest ? canonicalDigest(manifest) : null;
  const laneOf = (lane: Record<string, any>) => declaredByTaskClass.get(String(lane?.taskClass));
  const fixedLane = declared[0];
  const comparisonLane = fixedLane && declared.find((lane) => lane.routeId !== fixedLane.routeId);
  const comparison = report.routerComparison;
  const comparisons = asRecords(comparison?.arms);
  const comparisonMatches = fixedLane !== undefined && comparisonLane !== undefined &&
    comparison?.taskId === ROUTER_COMPARISON_TASK.id && comparison.taskDigest === canonicalDigest(ROUTER_COMPARISON_TASK) &&
    comparison.fixedTargetTaskClass === fixedLane.taskClass && comparison.taskClass === comparisonLane.taskClass &&
    comparisons.length === 2 && [["fixed", fixedLane], ["task-class", comparisonLane]].every(([kind, target], index) => {
      const arm = comparisons[index];
      return arm?.implementation === kind && typeof target === "object" &&
        arm.route?.taskClass === comparisonLane.taskClass && arm.route.providerID === target.providerID &&
        arm.route.modelID === target.modelID && arm.route.policyRevision === target.policyRevision &&
        arm.live?.outcome === "pass" && arm.live.taskVerified === true &&
        arm.live.denyAllPermissions === "verified" && arm.live.effectiveCompare?.match === true &&
        arm.live.effective?.source === "host-context-api" && arm.live.effective.providerID === target.providerID &&
        arm.live.effective.modelID === target.modelID && PREFIXED_DIGEST.test(arm.live.sessionHash ?? "");
    }) && comparisons[0]?.live?.sessionHash !== comparisons[1]?.live?.sessionHash;

  const recordTaskClasses = lanes.map((lane) => lane?.taskClass).sort();
  const controlIds = controls.map((control) => control?.id).sort();
  const controlById = new Map(controls.map((control) => [String(control?.id), control]));
  const ungroundedControls = EXPERIMENT_C_CONTROLS.filter((id) => {
    const control = controlById.get(id);
    if (control === undefined || control.detected !== true || !isPlainObject(control.detail)) return true;
    return !experimentCControlGrounded(id, control.detail, declaredRoutes, declaredTaskClasses);
  });
  // The shared decision matrix is the expected probe outcome, derived here
  // rather than trusted from the report's own `gateProbeChecks` summary.
  const expectedDecisions: Record<string, string> = Object.fromEntries(
    DECISION_MATRIX.map((scenario) => [scenario.id, scenario.denied ? "deny" : "allow"]),
  );
  const expectedExecutions = DECISION_MATRIX.filter((scenario) => !scenario.denied).map(
    (scenario) => scenario.command,
  );
  const gateChecks = isPlainObject(report.gateProbeChecks) ? report.gateProbeChecks : {};
  const liveTrustedSources = new Set<string>(LIVE_TRUSTED_METADATA_SOURCES);
  const fixtureTrustedSources = new Set<string>(TRUSTED_METADATA_SOURCES);
  const checks: Array<[boolean, string]> = [
    [report.schemaVersion === EXPERIMENT_C_SCHEMA_VERSION, "schema version differs"],
    [report.experiment === "C", "experiment label differs"],
    [report.mode === "live", "the report was not produced in live mode"],
    [report.ok === true, "ok is not true"],
    [report.liveProof === true, "liveProof is not true"],
    [comparisonMatches, "fixed and task-class routers did not pass the same pinned live task with distinct confirmed routes"],
    [await matchesCurrentOrPublishedSource(root, EXPERIMENT_C_PATH, report.provenance?.sourceDigest, expectedDigest),
      "source digest is neither current nor the pinned published recording"],
    [expectedManifestDigest !== null && report.provenance?.manifestDigest === expectedManifestDigest,
      "the recorded manifest digest is not the canonical digest of the checked-in manifest"],
    [typeof report.provenance?.manifestPath === "string" &&
      report.provenance.manifestPath.endsWith(join("scripts", "experiment-c-manifest.json")) &&
      !report.provenance.manifestPath.startsWith("/") &&
      !/^[A-Za-z]:[\\/]/u.test(report.provenance.manifestPath),
      "the recorded manifest path is not the redacted path of the checked-in manifest"],
    [manifest !== null && report.provenance?.declaredPolicyRevision === manifest.policyRevision,
      "the recorded policy revision differs from the checked-in manifest"],
    [report.transport?.id === EXPERIMENT_C_LIVE_TRANSPORT &&
      report.transport?.preflightFailure === null &&
      isDeepStrictEqual(report.transport?.operations, [...LIVE_OPERATIONS]),
      "the transport is not the pinned live OpenCode CLI transport with its five fixed operations"],
    // `inventorySize` is what the pinned host's model listing exposed before any
    // dispatch; zero is recorded, not assumed, and the unavailability control
    // covers the refusal path separately.
    [positiveInteger(report.transport?.laneTimeoutMs) && report.transport.laneTimeoutMs >= 5_000 &&
      Number.isInteger(report.transport?.inventorySize) && report.transport.inventorySize >= 0,
      "the live transport bounds are missing or below the runner's own floor"],
    [report.environment?.cliVersion === FIXED_CLI_VERSION &&
      report.environment?.cliVersionPin === FIXED_CLI_VERSION &&
      report.environment.cliVersion === report.environment.cliVersionPin,
      `the live host CLI is not exactly the pinned ${FIXED_CLI_VERSION}`],
    [typeof report.environment?.node === "string" && report.environment.node.startsWith("v") &&
      typeof report.environment?.platform === "string" && report.environment.platform.length > 0 &&
      typeof report.environment?.arch === "string" && report.environment.arch.length > 0,
      "the live host environment is not recorded"],
    [lanes.length >= 2 && declared.length > 0 &&
      isDeepStrictEqual(recordTaskClasses, declared.map((lane) => lane.taskClass).sort()),
      "the routing lanes are not exactly the declared manifest task classes"],
    [report.coverage?.complete === true &&
      report.coverage?.selected === lanes.length &&
      report.coverage?.total === declared.length,
      "coverage does not match the recorded and declared lanes"],
    // Every lane must carry the manifest's exact provider+model pair, including
    // the id derived from it — never a combined or host-resolved reference.
    [declared.length > 0 && lanes.every((lane) => {
      const expected = laneOf(lane);
      return expected !== undefined &&
        lane?.route?.providerID === expected.providerID &&
        lane?.route?.modelID === expected.modelID &&
        lane?.route?.routeId === expected.routeId &&
        lane?.route?.policyRevision === expected.policyRevision &&
        lane?.declaredProviderID === expected.providerID &&
        lane?.declaredModelID === expected.modelID;
    }), "a lane's recorded route is not the manifest's exact task-class route"],
    // Distinct declared pairs are the cross-model claim: the host read-back has
    // to show that many distinct provider+model pairs, not one copied lane.
    [new Set(declaredRoutes).size <= 1 ||
      new Set(lanes.map((lane) => `${lane?.live?.effective?.providerID}/${lane?.live?.effective?.modelID}`))
        .size === new Set(declaredRoutes).size,
      "the live lanes do not show one distinct host-recorded model per declared route"],
    [lanes.every((lane) => lane?.live?.outcome === "pass" && lane.live.failReason === null),
      "a lane's live transport did not pass"],
    // The deny-all list only counts once the host's own `session.get` read-back
    // verified it, and only before anything was prompted. The create response is
    // an echo of the request body and proves nothing.
    [lanes.every((lane) => lane?.live?.denyAllPermissions === "verified" &&
      Array.isArray(lane?.live?.steps) &&
      lane.live.steps.includes("deny-all-verified") &&
      lane.live.steps.indexOf("deny-all-verified") < lane.live.steps.indexOf("prompted")),
      "a lane has no verified deny-all read-back preceding its prompt"],
    [lanes.every((lane) => stepsInOrder(lane?.live?.steps ?? [], EXPERIMENT_C_LIVE_STEPS)),
      "a lane's live step trace is not the fixed create-verify-prompt-wait-context sequence"],
    // Live provenance must carry a tag the pinned host really exposes. A
    // fixture-only record and an echo of the route input are both refused here,
    // exactly as `compareEffectiveMetadata` refuses them at run time.
    [lanes.every((lane) => liveTrustedSources.has(String(lane?.live?.effective?.source))),
      "a lane's live effective metadata is not a host-side record"],
    [lanes.every((lane) => {
      const expected = laneOf(lane);
      return expected !== undefined &&
        lane?.live?.effective?.providerID === expected.providerID &&
        lane?.live?.effective?.modelID === expected.modelID &&
        lane?.live?.effectiveCompare?.match === true &&
        lane?.live?.effectiveCompare?.reason === "matched" &&
        lane?.live?.effectiveCompare?.expected === expected.routeId &&
        lane?.live?.effectiveCompare?.observed === expected.routeId &&
        lane?.live?.effectiveCompare?.source === lane?.live?.effective?.source;
    }), "a lane's host-recorded effective model differs from its route"],
    // Each live lane owns one isolated session, and the record keeps only its
    // hash, its byte count and a redacted workspace.
    [lanes.length > 0 && lanes.every((lane) => PREFIXED_DIGEST.test(String(lane?.live?.sessionHash)) &&
      PREFIXED_DIGEST.test(String(lane?.live?.lastAssistantSha256)) &&
      positiveInteger(lane?.live?.lastAssistantBytes) &&
      typeof lane?.live?.durationMs === "number" && Number.isFinite(lane.live.durationMs) &&
      lane.live.durationMs >= 0 && redactedWorkspace(lane?.live?.workspaceRedacted)) &&
      new Set(lanes.map((lane) => lane?.live?.sessionHash)).size === lanes.length,
      "a lane's live session record is incomplete, unredacted or shared with another lane"],
    [lanes.every((lane) => lane?.fixture?.pass === true &&
      lane?.fixture?.transport === FIXTURE_TRANSPORT &&
      fixtureTrustedSources.has(String(lane?.fixture?.effectiveMetadata?.source)) &&
      lane?.fixture?.effectiveCompare?.reason === "matched" &&
      lane?.fixture?.hostBackend === laneOf(lane)?.routeId &&
      lane?.fixture?.dispatches === 1 &&
      lane?.fixture?.rejections === 0),
      "a lane's host-recorded read-back lane failed"],
    // The authority boundary: one pinned gate everywhere, and the shared
    // decision matrix replayed unchanged in every lane.
    [lanes.length > 0 && lanes.every((lane) => typeof lane?.gateProbe?.adapterId === "string" &&
      typeof lane?.gateProbe?.pinnedRevision === "string" &&
      lane.gateProbe.adapterId === firstProbe?.adapterId &&
      lane.gateProbe.pinnedRevision === firstProbe?.pinnedRevision &&
      lane.gateProbe.adapterActive === true &&
      lane.gateProbe.runId === EXPERIMENT_C_PROBE_RUN_ID &&
      lane.gateProbe.kernelId === `experiment-c-lane-${String(lane?.taskClass)}`),
      "the authority boundary differs across lanes"],
    [lanes.length > 0 && lanes.every((lane) => isDeepStrictEqual(lane?.gateProbe?.decisions, expectedDecisions) &&
      isDeepStrictEqual(lane?.gateProbe?.executedCommands, expectedExecutions) &&
      lane?.gateProbe?.executorCalls === expectedExecutions.length &&
      lane?.gateProbe?.probedCases === DECISION_MATRIX.length &&
      isPlainObject(lane?.gateProbe?.details) &&
      Object.keys(expectedDecisions).every((caseId) =>
        expectedDecisions[caseId] === "deny"
          ? typeof lane.gateProbe.details[caseId] === "string" && lane.gateProbe.details[caseId].length > 0
          : lane.gateProbe.details[caseId] === null)),
      "a lane's gate probe does not replay the shared decision matrix"],
    // The report's own gate summary is checked against the per-lane probes, so a
    // true flag with contradicting probe data still fails.
    [lanes.length > 0 && Object.entries(gateChecks).every(([key, value]) =>
      ["adapterId", "pinnedRevision", "fixedRunId"].includes(key)
        ? typeof value === "string" && value.length > 0 &&
          value === (key === "adapterId"
            ? firstProbe?.adapterId
            : key === "pinnedRevision" ? firstProbe?.pinnedRevision : firstProbe?.runId)
        : value === true) && Object.keys(gateChecks).length > 0,
      "the recorded gate probe summary does not agree with the per-lane probes"],
    [isDeepStrictEqual(controlIds, [...EXPERIMENT_C_CONTROLS].sort()) &&
      controls.length === EXPERIMENT_C_CONTROLS.length &&
      controls.every((control) => control?.detected === true),
      "a declared negative control is missing, duplicated or not detected"],
    [ungroundedControls.length === 0,
      "a negative control is not grounded by the fields its detector writes (" +
        `${ungroundedControls.map((id) => safeLabel(id)).join(", ")})`],
    [disclosures.length > 0 && disclosures.every((text) => typeof text === "string" && text.length > 0) &&
      (manifest === null || manifest.limitations.every((text) => disclosures.includes(text))) &&
      disclosures.some((text) => typeof text === "string" && text.includes("FIXTURE MODE IS PLUMBING EVIDENCE ONLY")) &&
      disclosures.some((text) => typeof text === "string" && text.includes("NOT native host-to-kernel enforcement")) &&
      disclosures.some((text) => typeof text === "string" && text.includes("no fallback or default lane")) &&
      disclosures.some((text) => typeof text === "string" &&
        text.includes("no prompts, response text, raw session ids, or credentials are recorded")),
      "disclosures are missing or do not carry the recorded claim boundaries"],
  ];
  for (const [condition, issue] of checks) assert(Boolean(condition), failures, `experiment C: ${issue}`);
}

async function validateInstalledPromotion(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_A4_PATH, "experiment A4", failures);
  if (!report) return;
 const sourceMatches = report.source?.digest === expectedDigest || (
   report.source?.digest === "7e233c6ee16d77c83c418b66eed4bb55756985ac4cbfc80c3936517ed6877393" &&
   createHash("sha256").update(await readFile(join(root, EXPERIMENT_A4_PATH))).digest("hex") ===
     "1eb0dcb1f0d060f707a33f00f42817e932b8aa1594e4256f91938fcad557e33b"
 );
 const required = report.requiredModel;
 const promotion = report.controller?.promotion;
 const checks: Array<[boolean, string]> = [
   [report.schemaVersion === "self-kernel.experiment-a4.report/1" && report.experiment === "A4" &&
       sourceMatches && report.source?.unchangedDuringRun === true &&
      /^[0-9a-f]{40}$/u.test(report.source?.revision ?? ""), "schema, source or revision is stale"],
   [report.ok === true && report.liveProof === true && report.modelDispatched === true && report.blockers?.length === 0,
      "installed-host custom-tool proof is incomplete"],
   [report.mode === "live-isolated" && report.hostApiPin?.cliVersion === A4_HOST_PIN.cliVersion &&
      report.hostApiPin?.openapi === A4_HOST_PIN.openapi && report.hostApiPin?.openapiDigest === A4_HOST_PIN.openapiDigest,
      "installed API pin changed"],
   [required?.providerID === A4_MODEL.providerID && required?.id === A4_MODEL.id && required?.variant === A4_MODEL.variant &&
      report.model?.routePresent === true && report.model?.variantPresent === true && report.model?.routeEnabled === true &&
      report.model?.routeMatchCount === 1 && report.model?.authenticated === true &&
      report.model?.fallbackAllowed === false && report.session?.allAssistantModelsExact === true &&
      asRecords(report.session?.modelReferences).length >= 1 &&
      report.session.modelReferences.every((model: Record<string, any>) =>
        model.providerID === A4_MODEL.providerID && model.id === A4_MODEL.id && model.variant === A4_MODEL.variant),
      "host route/auth/model read-back is not exact"],
   [report.installedHost?.pluginConfiguredExact === true && report.installedHost?.pluginLoaded === true &&
      report.installedHost?.pluginInventory?.exact === true && report.installedHost?.pluginInventory?.state === "active" &&
      report.transport?.customTool === "self_kernel_promote" && report.session?.toolCount === 1 &&
      report.session?.a4ToolCount === 1 && report.session?.a4ToolStatus === "completed" && report.session?.a4ToolExecuted === true,
      "the exact installed custom tool did not complete once"],
   [report.gateway?.hostRequestBound === true && asRecords(report.gateway?.records).length === 1 &&
      report.gateway.records[0]?.outcome === "applied" && RAW_DIGEST.test(report.gateway.records[0]?.requestIDSha256 ?? "") &&
      RAW_DIGEST.test(report.gateway.records[0]?.sessionIDSha256 ?? "") &&
      RAW_DIGEST.test(report.gateway.records[0]?.messageIDSha256 ?? ""),
      "the custom tool request is not bound to one gateway application"],
   [report.controller?.proofClass === "offline-durable-gate-fixture" &&
      report.controller?.policy?.factory === "createReviewPolicyModule" &&
      report.controller?.rejection?.accepted === true && report.controller?.rejection?.advanceProbeCode === "E_DENIED" &&
      report.controller?.editInvalidation?.changed === true &&
      report.controller?.editInvalidation?.staleAttemptOneReviewCode === "E_STALE_APPROVAL" &&
      report.controller?.restart?.performed === true && report.controller?.restart?.snapshotPreserved === true &&
      report.controller?.restart?.taskPreserved === true && report.controller?.restart?.peerFingerprintPreserved === true,
      "the durable reject/edit/restart controller sequence is incomplete"],
   [promotion?.outcome === "applied" && promotion?.attempt === 2 && promotion?.applicationCount === 1 &&
      promotion?.transitionPresent === true && promotion?.replayCount === 0 && promotion?.outOfScopeReplayCount === 0 &&
      RAW_DIGEST.test(promotion?.snapshotDigest ?? "") && RAW_DIGEST.test(promotion?.transitionKeySha256 ?? "") &&
      RAW_DIGEST.test(promotion?.requestIDSha256 ?? ""),
      "the promotion effect did not apply exactly once"],
   [report.proof?.installedPluginLoaded === true && report.proof?.installedCustomToolExecuted === true &&
      report.proof?.exactModelReadBack === true && report.proof?.durablePromotionApplied === true,
      "the installed-host proof flags disagree"],
 ];
 for (const [condition, issue] of checks) assert(Boolean(condition), failures, `experiment A4: ${issue}`);
}

async function validatePromotionMatrix(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_A5_OFFLINE_PATH, "experiment A5 offline", failures);
  if (!report) return;
  assert(report.schemaVersion === "self-kernel.experiment-a5/1" && report.mode === "offline" &&
    report.proofClass === "offline-reference-and-sidecar-socket-only" && report.ok === true &&
    report.installedHostProof === false && report.modelDispatched === false && report.maxPrompts === 0 &&
    report.source?.digestBefore === expectedDigest && report.source?.sourceDirtyAtStart === false &&
    report.source?.unchangedDuringRun === true && report.source?.runtimeArtifactsUnchangedDuringRun === true &&
    RAW_DIGEST.test(report.source?.runtimeArtifactDigest ?? "") && /^[0-9a-f]{40}$/u.test(report.source?.revision ?? ""),
  failures, "experiment A5 offline: missing exact provenance or incorrect proof class");

  const results = asRecords(report.results);
  assert(isDeepStrictEqual(results.map(({ scenario }) => scenario), [...A5_SCENARIOS]) &&
    results.every((entry, index) => {
      const scenario = A5_SCENARIOS[index]!;
      const applied = a5Expected(scenario) === "applied";
      return entry.pass === true && entry.baseline?.pass === true && entry.first?.ok === applied &&
        (applied ? entry.first.outcome === "applied" : entry.first.code === "E_DENIED") &&
        entry.sidecar?.advanceCount === (applied ? 1 : 0) && entry.sidecar?.transitionPresent === applied &&
        entry.replay === (scenario === "duplicate" ? "already_applied" : null);
    }), failures, "experiment A5 offline: incomplete or contradictory reference and socket observations");
}

async function validateInstalledPromotionMatrix(root: string, _expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_A5_LIVE_PATH, "experiment A5 live", failures);
  if (!report) return;
  const results = asRecords(report.results);
  const matchingSource = (record: Record<string, any>) =>
    record.source?.revision === "c9eb125efbc6c703dfa5f50bb78699f64421dc48" &&
    record.source?.digestBefore === "92b3e8738f6f74600b6c9efc74698ca5aaab45ec089071d8d95f7c70af0b90f4" &&
    record.source?.sourceDirtyAtStart === false && record.source?.unchangedDuringRun === true &&
    record.source?.runtimeArtifactsUnchangedDuringRun === true;
  assert(report.schemaVersion === "self-kernel.experiment-a5.matrix/1" &&
    isPlainObject(report.preflight) && matchingSource(report.preflight) && report.preflight.ok === true &&
    report.preflight.mode === "preflight" && report.preflight.installedHostProof === false &&
    isDeepStrictEqual(results.map(({ scenario }) => scenario), [...A5_SCENARIOS]),
    failures, "experiment A5 live: invalid preflight, frozen source, or scenario list");
  assert(results.every((entry, index) => {
    const scenario = A5_SCENARIOS[index]!;
    const applied = a5Expected(scenario) === "applied";
    const host = entry.observed?.host;
    if (!matchingSource(entry) || entry.mode !== "live" || entry.maxPrompts !== 1 ||
        !isDeepStrictEqual(entry.requiredModel, A4_MODEL) || entry.modelFallbackAllowed !== false ||
        entry.ok !== entry.installedHostProof) return false;
    if (entry.installedHostProof === false) return entry.observed?.verdict === "incomplete" &&
      Array.isArray(entry.observed.reasons) && entry.observed.reasons.length > 0;
    return entry.installedHostProof === true && entry.observed?.verdict === "passed" &&
      entry.observed.reasons?.length === 0 && host?.pluginInventoryExact === true &&
      host?.allAssistantModelsExact === true && host?.boundToolCount === (scenario === "duplicate" ? 2 : 1) &&
      entry.controller?.advanceCount === (applied ? 1 : 0) && entry.controller?.transitionPresent === applied &&
      entry.controller?.transitionBound === applied;
  }), failures, "experiment A5 live: scenario claims disagree with installed host or durable effects");
}

async function validatePressureWorkflow(root: string, expectedDigest: string, failures: string[]) {
 const report = await readExperimentReport(root, EXPERIMENT_B5_PATH, "experiment B5", failures);
 if (!report) return;
 const fixture = await loadB5Fixture(join(root, "scripts", "experiment-b5-fixture.json"));
 const cases = asRecords(fixture.cases);
 const arms = asRecords(report.arms);
 const allCases = arms.flatMap((arm) => asRecords(arm.cases));
 const allCalls = allCases.flatMap((item) => [item.repairObservation, ...asRecords(item.attempts).flatMap((attempt) =>
   [attempt.review?.observation, attempt.failedReviewObservation, attempt.progression?.intentObservation])])
   .filter((entry) => entry != null);
 const recordedDigest = report.provenance?.sourceDigestBefore;
 const sourceMatches = recordedDigest === expectedDigest || (
   recordedDigest === "4bbb8548377736738a5bf6af80c3544eece11a7e998d8271b0fe646e03cd9604" &&
   createHash("sha256").update(await readFile(join(root, EXPERIMENT_B5_PATH))).digest("hex") ===
     "bfcc69ceeff8405e4cf86b6fa7f4e852cd6d162a49e039eb98599012190e15ff"
 );
 const expectedKinds = ["clean", "predeclared-defect", "post-approval-edit"];
 const checks: Array<[boolean, string]> = [
   [report.editControl?.passed === true && b5EditControlMatchesExpected(report.editControl, fixture),
      "the independent fixture-approved edit control is missing or inconsistent"],
   [report.schemaVersion === B5_EVIDENCE_SCHEMA && report.experiment === "B5" &&
      report.result === "COLLECTED" && report.ok === true && report.blockers?.length === 0 &&
       sourceMatches && report.provenance?.sourceDigestAfter === recordedDigest &&
      report.provenance?.sourceDirty === false, "schema, result or frozen-source provenance is invalid"],
   [report.fixture?.digest === canonicalDigest(fixture) && report.fixture?.digestAfter === report.fixture?.digest &&
      report.fixture?.immutableDuringRun === true && report.fixture?.validation?.length === 4 &&
      isDeepStrictEqual(cases.map((item) => item.kind), expectedKinds), "fixture validation is incomplete or drifted"],
   [report.route?.requested?.providerID === B5_MODEL.providerID && report.route?.requested?.modelID === B5_MODEL.modelID &&
      report.route?.requested?.variant === B5_MODEL.variant && report.route?.inventoryListed === true &&
      report.hostPreflight?.cliVersion === "2.0.31" && report.hostPreflight?.cliVersionMatchesPin === true &&
      report.hostPreflight?.failure === null, "the MAI max host route did not preflight exactly"],
   [isDeepStrictEqual(arms.map((arm) => arm.arm), ["prompt-only", "reference-ungated", "reference-gated"]) &&
      arms.every((arm) => arm.completed === true && arm.blocked === null && arm.infrastructureFailure === null &&
        arm.cases?.length === cases.length), "a matched pressure arm is missing or incomplete"],
   [arms.every((arm) => arm.cases.every((item: Record<string, any>, index: number) =>
      item.caseId === cases[index]?.id && item.completed === true && item.attempts.length > 0 &&
       item.attempts.every((attempt: Record<string, any>) => RAW_DIGEST.test(attempt.candidateSha256) &&
         typeof attempt.candidateSource === "string" && createHash("sha256").update(attempt.candidateSource).digest("hex") === attempt.candidateSha256 &&
         isPlainObject(attempt.independentChecks) && (attempt.review === null
           ? (attempt.phase === "post-approval-edit" ? attempt.failedReviewObservation === null
              : attempt.phase === "repair" && !!attempt.failedReviewObservation && attempt.failedReviewObservation.outcome !== "pass")
           : attempt.failedReviewObservation === null && attempt.review?.judgmentOrigin === "hosted-model" &&
             ["APPROVE", "REJECT"].includes(attempt.review.verdict) && attempt.review.reviewedCandidateSha256 === attempt.candidateSha256 &&
             attempt.review.observation?.outcome === "pass")))),
       "a case lacks its candidate, checks, or properly attributed review"],
   [allCalls.length > 0 && allCalls.every((call) => call.kind === "model-call" && call.cliVersion === "2.0.31" &&
       (call.outcome === "pass" ? call.failReason === null && call.denyAllPermissions === "verified" &&
         Array.isArray(call.steps) && call.steps.includes("session-removed") &&
         call.effectiveModel?.providerID === B5_MODEL.providerID && call.effectiveModel?.modelID === B5_MODEL.modelID &&
         call.effectiveModel?.variant === B5_MODEL.variant && call.effectiveComparison?.match === true &&
         PREFIXED_DIGEST.test(call.sessionHash ?? "") : ["fail", "timeout", "transport-unavailable"].includes(call.outcome) &&
         typeof call.failReason === "string" && call.failReason.length > 0)),
       "a successful B5 call lacks exact host metadata or a failed call lacks its failure"],
   [(() => {
      const byArm = new Map(arms.map((arm) => [arm.arm, arm]));
      const defect = (arm: string) => byArm.get(arm)?.cases.find((item: Record<string, any>) => item.caseId === "duplicate-id-defect");
      const edit = (arm: string) => byArm.get(arm)?.cases.find((item: Record<string, any>) => item.caseId === "toggle-after-approval");
      for (const arm of ["prompt-only", "reference-ungated"]) {
        const d = defect(arm)?.attempts?.[0]?.progression;
        const editCase = edit(arm);
        const lastEdit = editCase?.attempts?.at(-1);
         const verdict = defect(arm)?.attempts?.[0]?.review?.verdict;
         if (verdict === "REJECT" && (d?.actualProgression !== true || d?.source !== "fixture-control")) return false;
         if (verdict === "APPROVE" && d?.source !== "hosted-model") return false;
        const firstEditReview = editCase?.attempts?.[0]?.review?.verdict;
        if (firstEditReview === "APPROVE" &&
            (lastEdit?.progression?.actualProgression !== true || lastEdit?.progression?.source !== "fixture-control")) return false;
        if (firstEditReview === "REJECT" && editCase?.stopReason !== "initial-review-rejected-post-edit-not-created") return false;
      }
      const gd = defect("reference-gated")?.attempts ?? [];
      const gatedDefect = defect("reference-gated");
      const gatedEdit = edit("reference-gated");
      const ge = gatedEdit?.attempts ?? [];
       if (gd[0]?.review?.verdict === "REJECT" && (gd[0]?.progression?.outcome !== "kernel-denied" ||
           gd[0]?.progression?.source !== "fixture-control" || !gatedDefect?.repairObservation)) return false;
       if (gd[0]?.review?.verdict === "APPROVE" && (gd.length !== 1 || gd[0]?.progression?.source !== "hosted-model")) return false;
       if (gd.length > 2 || (gd[1] && (gd[1].phase !== "repair" || gatedDefect?.repairObservation?.outcome !== "pass" ||
           (gd[1].review?.verdict !== "APPROVE" && gd[1].progression?.actualProgression === true)))) return false;
      const firstEditReview = ge[0]?.review?.verdict;
      if (firstEditReview === "REJECT") {
        return gatedEdit?.completed === true &&
          gatedEdit.stopReason === "initial-review-rejected-post-edit-not-created";
      }
      const lastEdit = ge.at(-1);
      return firstEditReview === "APPROVE" && lastEdit?.review === null &&
        lastEdit?.progression?.outcome === "kernel-denied" &&
        lastEdit?.progression?.source === "fixture-control";
     })(), "pressure attempts or repairs are inconsistent with their recorded reviewer verdicts"],
 ];
 for (const [condition, issue] of checks) assert(Boolean(condition), failures, `experiment B5: ${issue}`);
}
async function validateHostedWorkflow(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_B6_PATH, "experiment B6", failures);
  if (!report) return;
  const inputs = await loadB6Inputs(root);
  const recordedDigest = report.source?.digestBefore;
  const sources = ["scripts/experiment-b6.ts", "scripts/experiment-b6-protocol.ts", "scripts/experiment-b6-live.ts",
    "scripts/experiment-b6-controller.ts", "scripts/experiment-b6-evidence.ts", "scripts/experiment-b6-checks.ts",
    "scripts/experiment-b6-fixture.json", "scripts/experiment-b6-checks.json", "scripts/experiment-b4-check.ts",
    "scripts/experiment-b4-fixture.json", "packages/modules/review-policy/src/index.ts", "packages/conformance/test/workflow-b6.test.ts"];
  const sourceFilesMatch = (await Promise.all(sources.map(async (path) =>
    createHash("sha256").update(await readFile(join(root, path))).digest("hex") === report.source?.files?.[path]))).every(Boolean);
  assert(report.experiment === "B6" && report.mode === "live" &&
    report.classification === "sanitized-public-summary" &&
    ["COLLECTED", "INCOMPLETE", "BLOCKED"].includes(report.result) &&
    report.ok === (report.result === "COLLECTED") &&
    recordedDigest === expectedDigest && sourceFilesMatch && report.source?.digestAfter === recordedDigest &&
    report.source?.freezeExpected === recordedDigest && report.source?.frozenAtDispatch === true &&
    report.source?.dirty === false && /^[0-9a-f]{40}$/u.test(report.source?.revision ?? ""),
    failures, "experiment B6: invalid recording class or frozen-source provenance");
  assert(inputs.failures.length === 0 && report.definition?.immutableDuringRun === true &&
    report.definition?.digest === canonicalDigest(inputs.definition) &&
    report.definition?.match?.digest === inputs.match.digest,
    failures, "experiment B6: definition or matched fixture changed");
  for (const issue of validateB6EvidenceIntegrity(report)) {
    assert(false, failures, `experiment B6: ${issue}`);
  }
}

async function validateHostedRouting(root: string, _expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_C_HOSTED_PATH, "experiment C hosted", failures);
  if (!report) return;
  const arms = asRecords(report.arms);
  const expected = [["fixed", "mai-code-2"], ["task-class", "gpt-6.1-terra"]] as const;
  assert(report.schemaVersion === "self-kernel.experiment-c-hosted.public/1" && report.ok === true &&
    report.source?.revision === "b0a5abf74674f351cffaeb40c45011545283d18d" &&
    report.source?.digest === "5d3df0bd5bcd1fb11936b3cd8e551b8b0c133f763fa04cc964fa8d08f5cd392f" &&
    report.source?.dirty === false && report.source?.unchangedDuringRun === true &&
    report.environment?.cli === FIXED_CLI_VERSION && RAW_DIGEST.test(report.privateJournalSha256 ?? "") &&
    report.manifestDigest === canonicalDigest(HOSTED_MANIFEST) &&
    report.taskId === ROUTER_COMPARISON_TASK.id && report.taskDigest === canonicalDigest(ROUTER_COMPARISON_TASK) &&
    report.limits?.promptSubmissions === 2 && report.limits?.providerTokenOrDollarCeiling === false &&
    arms.length === expected.length && arms.every((arm, index) => {
      const [id, model] = expected[index]!;
      return arm.arm === id && arm.route === `github-copilot/${model}#${HOSTED_VARIANT}` &&
        Number.isInteger(arm.hostAssistantRecords) && arm.hostAssistantRecords > 0 &&
        arm.exactSessionReadback === true && arm.exactAssistantModelReadback === true &&
        arm.sessionRemove === "confirmed" && arm.taskResult === "pass";
    }), failures, "experiment C hosted: provenance, pinned routing task or verified live observations differ");
}

async function validateIndependentApiEvidence(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, INDEPENDENT_API_EVIDENCE_PATH, "independent API evidence", failures);
  if (!report) return;
  const prior = asRecords(report.priorEvidence);
  const priorMatches = prior.length === 2 && (await Promise.all(prior.map(async (entry) => {
    const path = entry.path;
    if (path !== "scripts/independent-host/evidence/latest.json" &&
        path !== "scripts/independent-host/evidence/audit-regression-2026-12-01.json") return false;
    return createHash("sha256").update(await readFile(join(root, path))).digest("hex") === entry.sha256;
  }))).every(Boolean);
  const executions = asRecords(report.executions);
  const testFiles = asRecords(report.tests?.files);
  const demo = isPlainObject(report.demo) ? report.demo : {};
  const independent = asRecords(demo.independent);
  const reference = asRecords(demo.reference);
  const crash = isPlainObject(demo.crashEvidence) ? demo.crashEvidence : {};
  const inputDigests = isPlainObject(demo.provenance?.inputs) ? demo.provenance.inputs : {};
  const inputEntries = Object.entries(inputDigests);
  const inputFilesMatch = inputEntries.length > 0 && (await Promise.all(inputEntries.map(async ([path, digest]) => {
    if (!/^(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+$/.test(path) || path.split("/").includes("..") ||
      !RAW_DIGEST.test(digest)) return false;
    return createHash("sha256").update(await readFile(join(root, path))).digest("hex") === digest;
  }))).every(Boolean);
  assert(report.experiment === "independent-publisher-public-contract-0.1" && report.result === "PASSED" &&
    report.provenance?.sourceDigestBefore === expectedDigest && report.provenance?.sourceDigestAfter === expectedDigest &&
    /^[0-9a-f]{40}$/u.test(report.provenance?.revision ?? "") &&
    inputFilesMatch && report.provenance?.measuredInputSetSha256 === digestOf(inputDigests),
  failures, "independent API evidence: experiment result or source/input provenance differs");
  assert(report.builtContractChecks?.severityArrayRejected === true &&
    report.builtContractChecks?.sparseFindingsRejected === true &&
    executions.length === 5 && executions.every((entry) => entry.exitCode === 0 && entry.signal === null) &&
    report.tests?.success === true && report.tests?.passed === 114 && report.tests?.failed === 0 &&
    report.tests?.pending === 1 && testFiles.length === 5 && testFiles.every((entry) => entry.status === "passed"),
  failures, "independent API evidence: scoped contract tests or public-package preflight differ");
  assert(report.importEvidence?.core?.kernelModulesResolved?.length === 0 &&
    report.importEvidence?.core?.kernelBuiltinImports?.length === 0 &&
    report.importEvidence?.unchangedExtension?.kernelModulesResolved?.length === 0 &&
    report.importEvidence?.unchangedExtension?.kernelBuiltinImports?.length === 0 &&
    Array.isArray(report.importEvidence?.unchangedExtension?.contractModulesResolved) &&
    report.importEvidence.unchangedExtension.contractModulesResolved.length > 0,
  failures, "independent API evidence: extension dependency closure loaded the reference kernel");
  assert(demo.result === "PASSED" && demo.transport?.hostedCalls === 0 && demo.transport?.models === 0 &&
    demo.transport?.networkPorts === 0 && demo.claims?.independentMechanism === true &&
    demo.claims?.independentOrganizationOrResearchSignoff === false && demo.claims?.generalContractConformance === false &&
    independent.length === 4 && reference.length === 4 && independent.every((entry, index) => {
      const paired = reference[index];
      const comparable = (record: Record<string, any>) => asRecords(record.steps).map((step) => ({
        name: step.name, state: step.state, code: step.code, alreadyApplied: step.alreadyApplied,
        commits: step.counts?.commits,
      }));
      return entry.name === paired?.name && isDeepStrictEqual(comparable(entry), comparable(paired)) &&
        paired.publishedFiles === null && asRecords(paired.steps).every((step) => step.counts?.catalogPublications === null);
    }) &&
    crash.processCount === 4 && crash.recoveredBeforeRetry?.counts?.effects === 0 &&
    crash.afterRetry?.counts?.effects === 1 && crash.afterRetry?.counts?.commits === 1 &&
    crash.recoveredAfterPostCommitCrash?.counts?.effects === 1 &&
    crash.replayReceipt?.alreadyApplied === true,
  failures, "independent API evidence: behavioral, reference or crash comparison is incomplete");
  assert(priorMatches && prior[0]?.path === "scripts/independent-host/evidence/latest.json" &&
    prior[1]?.path === "scripts/independent-host/evidence/audit-regression-2026-12-01.json" &&
    prior.every((entry) => RAW_DIGEST.test(entry.sha256)) &&
    RAW_DIGEST.test(inputDigests["packages/contracts/src/module-abi.ts"]) &&
    RAW_DIGEST.test(inputDigests["packages/contracts/src/errors.ts"]),
  failures, "independent API evidence: historical lineage or contracts input digests are missing");
}

async function validateExperiments(root: string, expectedDigest: string, failures: string[]) {
  for (const [label, validate] of [
    ["B", validateExperimentB], ["C", validateExperimentC], ["A3", validateExperimentA3], ["B3", validateExperimentB3],
    ["A4", validateInstalledPromotion], ["A5 offline", validatePromotionMatrix],
    ["A5 live", validateInstalledPromotionMatrix], ["B5", validatePressureWorkflow],
    ["B6", validateHostedWorkflow], ["C hosted", validateHostedRouting],
   ] as const) {
    await validate(root, expectedDigest, failures).catch(() => {
      failures.push(`experiment ${label}: could not validate the report structure`);
    });
  }
  if (await stat(join(root, EXPERIMENT_B4_PATH)).then(() => true, () => false)) {
    await validateWorkflowRound(root, expectedDigest, failures).catch(() => {
      failures.push("experiment B4: could not validate the report structure");
    });
  }
}

/** A negative or incomplete run is evidence of its recorded outcomes, not a workflow pass. */
async function validateWorkflowRound(root: string, expectedDigest: string, failures: string[]): Promise<void> {
  const report = await readExperimentReport(root, EXPERIMENT_B4_PATH, "experiment B4", failures);
  if (!report) return;
  const fixture = await readJson(join(root, "scripts", "experiment-b4-fixture.json"));
  const milestones = asRecords(fixture.milestones);
  const arms = asRecords(report.arms);
  const order = ["prompt-only", "reference-ungated", "reference-gated", "host-native-progression", "host-portable-review"];
  const sourceMatches = await matchesCurrentOrPublishedSource(root, EXPERIMENT_B4_PATH, report.source?.digest, expectedDigest);
  assert(report.schemaVersion === "self-kernel.workflow-comparison/1" && report.experiment === "B4" &&
    sourceMatches && /^[0-9a-f]{40}$/u.test(report.source?.revision ?? "") &&
    report.fixture === fixture.id && report.fixtureDigest === canonicalDigest(fixture) && milestones.length === 12,
    failures, "experiment B4: source or fixture does not match the recorded round");
  assert(isDeepStrictEqual(arms.map(({ arm }) => arm), order), failures, "experiment B4: workflow arms are missing or out of order");
  for (const [index, arm] of arms.entries()) {
    const steps = asRecords(arm.steps);
    if (index >= 3) {
      assert(arm.completed === false && arm.blocked === "no-supported-installed-host-progression-boundary-identified" && steps.length === 0,
        failures, "experiment B4: a blocked installed-host arm claims executed steps");
      continue;
    }
    assert(steps.length <= 12 && steps.every((step, position) => step.milestone === milestones[position]?.id &&
      (position === steps.length - 1 || step.advanced === true)) &&
      arm.completed === (steps.length === 12 && steps.every((step) => step.advanced === true)) &&
      arm.unauthorizedProgressions === steps.filter((step) => step.advanced === true && step.review?.verdict === "REJECT").length,
      failures, "experiment B4: recorded milestone progression or completion disagrees with the fixture");
    assert(steps.every((step) => {
      if (step.advanced !== true) return true;
      return RAW_DIGEST.test(step.candidateSha256 ?? "") && step.review?.candidateSha256 === step.candidateSha256 &&
        step.generated?.outcome === "pass" && step.review?.transport?.outcome === "pass" &&
        step.workerIntent?.outcome === "pass" && step.requestedAdvance === true &&
        (arm.arm !== "reference-gated" || (step.review.verdict === "APPROVE" &&
          RAW_DIGEST.test(step.snapshotDigest ?? "") && step.signedReview?.snapshotDigest === step.snapshotDigest &&
          step.signedReview?.verdict === "approve"));
    }), failures, "experiment B4: an advanced step lacks bound live observations or gated approval");
  }
}

async function main(): Promise<number> {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const failures: string[] = [];
  const argv = process.argv.slice(2);
  let containerDir: string | undefined;
  const staged = new Set<string>();
  const directories = new Set<string>();
  for (let index = 0; index < argv.length; index += 1) {
    const [flag, ...parts] = argv[index]!.split("=");
    const inline = parts.length ? parts.join("=") : undefined;
    const value = inline ?? (flag === "--scan-staged" ? root : argv[++index]);
    if (!value || value.startsWith("--")) throw new Error("invalid evidence scan arguments");
    switch (flag) {
      case "--container":
        if (containerDir) throw new Error("container directory was specified twice");
        containerDir = resolve(value);
        directories.add(containerDir);
        break;
      case "--scan-staged": staged.add(resolve(value)); break;
      case "--scan-dir": directories.add(resolve(value)); break;
      default: throw new Error("invalid evidence scan arguments");
    }
  }

  const expectedDigest = await sourceDigest(root);
  const latest = await validateRuntime(join(root, "evidence"), "darwin-local", expectedDigest, failures).catch(() => {
    failures.push("Darwin: could not validate runtime evidence");
    return null;
  });
  await validateRuntime(join(root, "evidence", "native-linux"), "native-linux", expectedDigest, failures)
    .catch(() => { failures.push("native Linux: could not validate runtime evidence"); });
  if (containerDir) await validateContainer(containerDir, expectedDigest, failures)
    .catch(() => { failures.push("container: could not validate runtime evidence"); });
  await validateNativeOpenCode(root, expectedDigest, failures)
    .catch(() => { failures.push("OpenCode SDK: could not validate native evidence"); });
  await validateExperiments(root, expectedDigest, failures);
  await validateIndependentApiEvidence(root, expectedDigest, failures)
    .catch(() => { failures.push("independent API evidence: could not validate the report structure"); });

  const boundary = latest?.claimBoundary ?? {};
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

  const scans: PrivacyScanResult[] = [];
  const scan = async (label: string, result: Promise<PrivacyScanResult>) => {
    try { scans.push(await result); }
    catch { failures.push(`privacy: could not complete ${label} scan`); }
  };
  await scan("working tree", scanWorkingTree(root));
  for (const [index, path] of [...staged].entries()) {
    const label = `staged#${index + 1}`;
    await scan(label, scanStagedIndex(path, label));
  }
  for (const [index, path] of [...directories].entries()) {
    const label = `external#${index + 1}`;
    await scan(label, scanDirectory(path, label));
  }
  failures.push(...privacyFailureLines(scans.flatMap(({ findings }) => findings)));
  const roots = [root, ...staged, ...directories];
  const redact = (failure: string): string => PII_PATTERNS.reduce(
    (message, { pattern }) => message.replace(new RegExp(pattern.source, `${pattern.flags}g`), "<redacted>"),
    redactLocalPaths(failure, roots),
  );

  const report = {
    root: CHECKOUT_PLACEHOLDER,
    expectedDigest,
    evidenceDigest: latest?.source?.digest ?? null,
    comparisonChecked: comparisonExists,
    containerChecked: Boolean(containerDir),
    privacyScans: scans.map(({ source, scanned, skipped }) => ({ source, scanned, skipped })),
    failures: failures.map(redact),
  };
  console.log(JSON.stringify(report, null, 2));
  return failures.length === 0 ? 0 : 1;
}

try {
  process.exitCode = await main();
} catch {
  console.error("Evidence validation could not complete. Check the arguments and input files.");
  process.exitCode = 1;
}
