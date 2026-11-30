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
 * 5. the two experiment reports under `evidence/experiments/` exist, carry the
 *    current source digest, and report a passing run: experiment B with every
 *    invariant passed over three matched pairs, experiment C in live mode with
 *    every lane host-confirmed;
 * 6. every 64-hex digest mentioned in `README.md` and `docs/*.md` is either
 *    the current source digest or an explicitly historical digest listed
 *    below — stale digest references fail the build;
 * 7. no text file in the repository contains home-directory paths, RFC1918
 *    addresses, `user@host` SSH destinations, private key material or token
 *    shapes.
 *
 * Exits non-zero with every accumulated failure. Node builtins only.
 */

import { createHash } from "node:crypto";
import { readFile, readdir, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { DECISION_MATRIX } from "../packages/conformance/test/fixtures/cross-harness-matrix.js";
import { sourceDigest } from "./source-digest.js";

/** Physical Mac↔Linux run recorded in the companion research repository. */
const ALLOWED_HISTORICAL_DIGESTS = new Set([
  "cad80272f9f9133f4d7ac4f2689052128a3dc14b6ec4c914c2119bca0cda3d13",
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
  join("evidence", "native-linux", "vitest.json"),
  join("evidence", "platform-comparison.json"),
  join("evidence", "opencode-native", "latest.json"),
  join("evidence", "experiments", "experiment-a3.json"),
  join("evidence", "experiments", "experiment-b3.json"),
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
const EXPERIMENT_C_PATH = join("evidence", "experiments", "experiment-c.json");
const EXPERIMENT_A3_PATH = join("evidence", "experiments", "experiment-a3.json");
const EXPERIMENT_B3_PATH = join("evidence", "experiments", "experiment-b3.json");

/** Report labels and the live transport pinned by `scripts/experiment-c-live.ts`. */
const EXPERIMENT_B_SCHEMA_VERSION = "0.1";
const EXPERIMENT_C_SCHEMA_VERSION = "self-kernel.experiment-c.report/1";
const EXPERIMENT_A3_SCHEMA_VERSION = "self-kernel.experiment-a3/1";
const EXPERIMENT_B3_SCHEMA_VERSION = "self-kernel.experiment-b3/1";
const EXPERIMENT_C_LIVE_TRANSPORT = "opencode-api-cli-background-service";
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
 * Experiment C: explicit pre-request routing plus the unchanged authority
 * boundary. The shape follows the report built by `scripts/experiment-c.ts`:
 * per lane `route` is the requested provider and model, `live.effective` is
 * the host-recorded read-back, and `gateProbe` is the same pinned gate. A
 * fixture-mode report is never accepted: `mode`, `liveProof` and the transport
 * identity all have to say live.
 */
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
  const cases: Array<Record<string, any>> = Array.isArray(report.cases) ? report.cases : [];
  const byId = new Map(cases.map((entry) => [entry.id, entry]));
  const faults = ["exit", "timeout", "malformed", "unavailable"].map((name) => byId.get(`fault-${name}`));
  const matrix = cases.filter((entry) => entry.group === "matrix");
  const matrixBaseIds = new Set(matrix.map((entry) => String(entry.id).replace(/#\d+$/, "")));
  const counted = (predicate: (entry: Record<string, any>) => boolean): number =>
    cases.filter((entry) => entry && typeof entry === "object" && predicate(entry)).length;
  const faultLikeDecision = (decision: unknown): boolean =>
    decision === "unavailable" || decision === "timeout" || decision === "invalid";
  const checks: Array<[boolean, string]> = [
    [report.schemaVersion === EXPERIMENT_A3_SCHEMA_VERSION && report.experiment === "A3-installed-cli-bridge",
      "schema version or experiment label differs"],
    [report.source?.digest === expectedDigest, "source digest is stale"],
    [typeof report.environment?.cliVersion === "string" && report.environment.cliVersion.includes("2.0.31"),
      "the installed CLI version is not the pinned 2.0.31"],
    [report.transport?.host?.includes("opencode serve") && report.transport?.plugin?.includes("permission.hook") &&
      report.transport?.kernel?.includes("policy.evaluate.v1"), "transport description is missing"],
    [/^sha256:[0-9a-f]{64}$/u.test(report.plugin?.sourceSha256 ?? ""), "plugin source digest is malformed"],
    [cases.length === 24 && report.totals?.cases === 24 && report.totals?.passed === 24 && report.totals?.failed === 0,
      "the report does not carry twenty-four passing cases"],
    [cases.every((entry) => entry.pass === true && entry.outcome?.idleOutcome === "succeeded"),
      "a case is marked failing or never reached a settled outcome"],
    [counted((entry) => entry.hostAssertion === "strict") === 9 && report.totals?.strictCases === 9 &&
      report.totals?.strictPassed === 9,
    "the strict host-enforcement cases are not all present and passing"],
    [counted((entry) => entry.hostAssertion === "tally") === 15 && report.totals?.tallyCases === 15 &&
      report.totals?.matrixRepeats === 3 && matrixBaseIds.size === 5 &&
      [...matrixBaseIds].every((id) => matrix.filter((entry) => String(entry.id).startsWith(`${id}#`)).length === 3),
    "the shared decision matrix was not replayed three times over five entries"],
    // Kernel-side claim: every gated case must carry the ledger decision it expected.
    [matrix.length === 15 && matrix.every((entry) => entry.server === "gated" &&
      entry.outcome?.kernelDecision === entry.expected) && report.totals?.matrixLedgerCorrect === 15,
    "the kernel ledger did not record the expected decision for every matrix replay"],
    [byId.get("allow-effect")?.outcome?.kernelDecision === "allow" &&
      byId.get("deny-effect")?.outcome?.kernelDecision === "deny" &&
      byId.get("configured-deny")?.outcome?.kernelDecision === null &&
      ["exit", "timeout", "malformed"].every((name) => faultLikeDecision(byId.get(`fault-${name}`)?.outcome?.kernelDecision)) &&
      byId.get("fault-unavailable")?.outcome?.kernelDecision === null,
    "a strict case does not carry the kernel ledger record its design allows"],
    [report.totals?.matrixHostBlocked === counted((entry) => entry.group === "matrix" && entry.outcome?.hostEnforced === true) &&
      report.totals?.matrixHostLateDenies === counted((entry) => entry.group === "matrix" && entry.outcome?.lateDeny === true) &&
      matrix.every((entry) => typeof entry.outcome?.hostEnforced === "boolean" || entry.outcome?.hostEnforced === null),
    "the host-enforcement tallies do not match the recorded per-case outcomes"],
    // Every rm_rf_leading replay must be a filesystem check, never an inferred one.
    [matrix.filter((entry) => String(entry.id).startsWith("matrix-rm_rf_leading#")).every((entry) =>
      entry.expectEffectPresent === true && typeof entry.outcome?.hostEnforced === "boolean" &&
      (entry.outcome?.hostEnforced === true || entry.outcome?.lateDeny === true)),
    "a probe-checked deny replay is missing its filesystem enforcement record"],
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
      byId.get("configured-deny")?.outcome?.pluginHookCalls === 0,
    "the host-native configured deny control did not block before the plugin"],
  ];
  for (const [condition, issue] of checks) assert(Boolean(condition), failures, `A3: ${issue}`);
}

/**
 * Experiment B3: thirty two-machine advance pairs plus one reject control. The
 * report is evidence only when every crash profile recovered to exactly one
 * sink effect and the reject control produced none.
 */
async function validateExperimentB3(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_B3_PATH, "experiment B3", failures);
  if (!report) return;
  const pairs: Array<Record<string, any>> = Array.isArray(report.pairs) ? report.pairs : [];
  const nonAdvance = (entry: Record<string, any>): boolean =>
    entry.profile === "reject-control" || entry.profile === "setup-kill";
  const advance = pairs.filter((entry) => !nonAdvance(entry));
  const normal = pairs.filter((entry) => entry.profile === "normal");
  const after = pairs.filter((entry) => entry.profile === "after-advance");
  const pending = pairs.filter((entry) => entry.profile === "pending");
  const reject = pairs.filter((entry) => entry.profile === "reject-control");
  const setupKill = pairs.filter((entry) => entry.profile === "setup-kill");
  const advanced = (entry: Record<string, any>): number => entry?.post?.advanced?.length ?? -1;
  const checks: Array<[boolean, string]> = [
    [report.schemaVersion === EXPERIMENT_B3_SCHEMA_VERSION && report.experiment === "B3-two-machine-outbox-crash",
      "schema version or experiment label differs"],
    [report.source?.digest === expectedDigest, "source digest is stale"],
    [report.totals?.pairs === advance.length && advance.length >= 30, "fewer than thirty advance pairs"],
    [report.totals?.normal === 20 && report.totals?.afterAdvance === 5 && report.totals?.pending === 5 &&
      report.totals?.rejectControls === 1 && report.totals?.setupKills === setupKill.length &&
      setupKill.length >= 3, "the profile counts differ from the declared matrix"],
    [report.totals?.passed === pairs.length && report.totals?.failed === 0, "a pair did not pass"],
    [pairs.every((entry) => entry.pass === true && Array.isArray(entry.failures) && entry.failures.length === 0),
      "a pair records failures"],
    [normal.length === 20 && normal.every((entry) => entry.workerExitCode === 0 && advanced(entry) === 1 &&
      entry.executorCrash?.crashed === true && entry.executorRecovery?.applied === 0 &&
      entry.sink?.distinct === 1 && entry.sink?.deliveries === 2),
    "a normal pair did not recover to exactly one effect after the executor crash"],
    [after.length === 5 && after.every((entry) => entry.workerExitCode === 137 && advanced(entry) === 1 &&
      entry.executorCrash?.crashed === true && entry.sink?.distinct === 1),
    "an after-advance crash pair did not recover from committed state"],
    [pending.length === 5 && pending.every((entry) => entry.preResume?.milestones?.[0]?.state === "awaiting_review" &&
      (entry.preResume?.advanced?.length ?? -1) === 0 && advanced(entry) === 1 &&
      entry.executorRecovery?.applied === 1 && entry.sink?.distinct === 1),
    "a pending-kill pair did not resume to exactly one advance and effect"],
    [reject.length === 1 && reject.every((entry) => entry.workerExitCode !== 0 && advanced(entry) === 0 &&
      entry.sink?.distinct === 0 && entry.executorRecovery?.applied === 0),
    "the reject control advanced or produced an effect"],
    [setupKill.length >= 3 && setupKill.every((entry) => {
      const decision = entry.reviewerDecision;
      const codes: string[] = Array.isArray(decision?.findingCodes) ? decision.findingCodes : [];
      const severities: string[] = Array.isArray(decision?.findingSeverities) ? decision.findingSeverities : [];
      const blockingFetchFailure = codes.findIndex(
        (code, position) =>
          (code === "artifact_unavailable" || code === "evidence_unavailable") && severities[position] === "blocking",
      );
      return decision?.found === true && decision.verdict === "reject" && blockingFetchFailure >= 0 &&
        decision.signature?.verified === true && decision.signature?.alg === "ES256" &&
        decision.reviewer?.kernelId === "reviewer-1" &&
        entry.post?.milestones?.[0]?.state === "awaiting_review" && advanced(entry) === 0 &&
        entry.sink?.distinct === 0 && entry.executorRecovery?.applied === 0;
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

async function validateExperimentC(root: string, expectedDigest: string, failures: string[]) {
  const report = await readExperimentReport(root, EXPERIMENT_C_PATH, "experiment C", failures);
  if (!report) return;
  const lanes: Array<Record<string, any>> = Array.isArray(report.lanes) ? report.lanes : [];
  const controls: Array<Record<string, any>> = Array.isArray(report.negativeControls) ? report.negativeControls : [];
  const disclosures: unknown[] = Array.isArray(report.disclosures) ? report.disclosures : [];
  const firstProbe = lanes[0]?.gateProbe;
  // Bind the record to the manifest it claims to have run: a truncated report
  // must not pass just because the lanes it kept are internally consistent.
  const manifest = await readJson(join(root, "scripts", "experiment-c-manifest.json")).catch(() => null);
  const manifestLanes: Array<Record<string, any>> = Array.isArray(manifest?.lanes) ? manifest.lanes : [];
  const manifestTaskClasses = manifestLanes.map((lane) => lane?.taskClass).sort();
  const recordTaskClasses = lanes.map((lane) => lane?.taskClass).sort();
  const controlIds = controls.map((control) => control?.id).sort();
  const checks: Array<[boolean, string]> = [
    [report.schemaVersion === EXPERIMENT_C_SCHEMA_VERSION, "schema version differs"],
    [report.experiment === "C", "experiment label differs"],
    [report.mode === "live", "the report was not produced in live mode"],
    [report.ok === true, "ok is not true"],
    [report.liveProof === true, "liveProof is not true"],
    [report.provenance?.sourceDigest === expectedDigest, "source digest is stale"],
    [typeof report.provenance?.manifestDigest === "string" &&
      PREFIXED_DIGEST.test(report.provenance.manifestDigest),
      "the manifest digest is missing or malformed"],
    [report.transport?.id === EXPERIMENT_C_LIVE_TRANSPORT &&
      report.transport?.preflightFailure === null &&
      Array.isArray(report.transport?.operations) && report.transport.operations.length > 0,
      "the transport is not the pinned live OpenCode CLI transport"],
    [typeof report.environment?.cliVersionPin === "string" &&
      report.environment?.cliVersion === report.environment.cliVersionPin,
      "the live host CLI version does not match the pin"],
    [Array.isArray(report.lanes) && lanes.length >= 2 &&
      manifestLanes.length > 0 && isDeepStrictEqual(recordTaskClasses, manifestTaskClasses),
      "the routing lanes do not cover the declared manifest task classes"],
    [report.coverage?.complete === true &&
      report.coverage?.selected === lanes.length &&
      report.coverage?.total === manifestLanes.length,
      "coverage does not match the recorded and declared lanes"],
    [lanes.every((lane) => typeof lane?.route?.providerID === "string" && lane.route.providerID.length > 0 &&
      typeof lane?.route?.modelID === "string" && lane.route.modelID.length > 0),
      "a lane has no explicit provider and model route"],
    [lanes.every((lane) => lane?.live?.outcome === "pass" && lane.live.failReason === null),
      "a lane's live transport did not pass"],
    [lanes.every((lane) => lane?.live?.effective?.providerID === lane?.route?.providerID &&
      lane?.live?.effective?.modelID === lane?.route?.modelID &&
      lane?.live?.effectiveCompare?.match === true),
      "a lane's host-recorded effective model differs from its route"],
    [lanes.every((lane) => typeof lane?.live?.effective?.source === "string" &&
      lane.live.effective.source.length > 0 && lane.live.effective.source !== "route-input-echo"),
      "a lane's effective metadata is not a host record"],
    [lanes.every((lane) => lane?.fixture?.pass === true),
      "a lane's host-recorded read-back lane failed"],
    [lanes.every((lane) => typeof lane?.gateProbe?.adapterId === "string" &&
      typeof lane?.gateProbe?.pinnedRevision === "string" &&
      lane.gateProbe.adapterId === firstProbe?.adapterId &&
      lane.gateProbe.pinnedRevision === firstProbe?.pinnedRevision),
      "the authority boundary differs across lanes"],
    [isDeepStrictEqual(controlIds, [...EXPERIMENT_C_CONTROLS].sort()) &&
      controls.every((control) => control?.detected === true),
      "a declared negative control is missing, duplicated or not detected"],
    [Array.isArray(report.disclosures) && disclosures.length > 0 &&
      disclosures.every((text) => typeof text === "string" && text.length > 0),
      "disclosures are missing"],
  ];
  for (const [condition, issue] of checks) assert(condition, failures, `experiment C: ${issue}`);
}

async function validateExperiments(root: string, expectedDigest: string, failures: string[]) {
  await validateExperimentB(root, expectedDigest, failures);
  await validateExperimentC(root, expectedDigest, failures);
  await validateExperimentA3(root, expectedDigest, failures);
  await validateExperimentB3(root, expectedDigest, failures);
}

async function main(): Promise<number> {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const failures: string[] = [];
  const [flag, containerDir, ...extra] = process.argv.slice(2);
  if (flag !== undefined && (flag !== "--container" || !containerDir || extra.length !== 0)) {
    throw new Error("usage: validate-evidence.ts [--container DIRECTORY]");
  }

  const expectedDigest = await sourceDigest(root);
  const latest = await validateRuntime(join(root, "evidence"), "darwin-local", expectedDigest, failures);
  await validateRuntime(join(root, "evidence", "native-linux"), "native-linux", expectedDigest, failures);
  if (containerDir) await validateContainer(resolve(containerDir), expectedDigest, failures);
  await validateNativeOpenCode(root, expectedDigest, failures);
  await validateExperiments(root, expectedDigest, failures);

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
    // Lockfiles carry registry author email addresses (public npm metadata).
    // Only that one email-shaped pattern is skipped there; local
    // paths, private addresses, private host names, keys and tokens are still
    // scanned in every file.
    const registryMetadata = path.endsWith("/package-lock.json");
    for (const { label, pattern } of PII_PATTERNS) {
      if (registryMetadata && label === "SSH user@host destination") continue;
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
    containerChecked: Boolean(containerDir),
    failures,
  };
  console.log(JSON.stringify(report, null, 2));
  return failures.length === 0 ? 0 : 1;
}

process.exitCode = await main();
