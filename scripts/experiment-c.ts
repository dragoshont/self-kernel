#!/usr/bin/env node

/**
 * Experiment C — explicit outer routing vs. the kernel authority boundary.
 *
 * Acceptance shape (from the audited plan, self-kernel-research
 * docs/adversarial-review.md, validated next step 3):
 *
 * 1. ROUTING is an explicit pre-request provider+model choice driven by a
 *    checked-in manifest (scripts/experiment-c-manifest.json). No
 *    cross-provider `experimental.model.resolve` is attempted; the manifest
 *    cannot even express a fallback or default lane.
 * 2. ROUTING behaviour is tested deterministically with a no-funded fixture
 *    host that is configured with its OWN backends (task class -> the model it
 *    really serves) and keeps its own backend ledger. It refuses a route that
 *    differs from its own backend, and effective provider/model is read back
 *    from the HOST record, never echoed from the route input. Fixture mode is
 *    plumbing evidence only: it proves the read-back and refusal paths, not
 *    that a live host routes as declared.
 * 3. AUTHORITY is probed per lane with the same harmless allow/deny decision
 *    matrix through the existing pinned gate (bounded OpenCode adapter) on a
 *    plain Kernel under fixed ids. Routing must not move the boundary.
 * 4. LIVE routing (opt-in, makes real model calls on the operator's active
 *    configuration): pinned OpenCode CLI v2.0.31 `api` operations
 *    (session.create → session.get deny-all read-back → session.prompt →
 *    experimental.session.wait → session.context) with a bounded per-lane
 *    deadline. Absent or mismatched host-recorded metadata is FAIL, never
 *    pass. `liveProof` is only true when EVERY manifest lane was run
 *    (`--lane` subsets are partial coverage and never claim full proof).
 *
 * Deliberate non-claims, restated in every report:
 * - The gate probes are separate from the generation transport; no native
 *   host-to-kernel enforcement of generation is claimed.
 * - Manifests, catalog listings, and fixture responses are not live-routing
 *   evidence.
 * - No fallback may weaken admission; unavailable models are observable.
 * - No statistics are computed; the report holds raw per-case records only.
 *
 * Usage (from the repository root, after `npm ci && npm run build`):
 *
 *   npx tsx scripts/experiment-c.ts                       # fixture mode
 *   npx tsx scripts/experiment-c.ts --mode live --confirm-paid
 *
 * Live mode is opt-in: it sends REAL prompts on the active OpenCode
 * configuration (both providers) and refuses to run without --confirm-paid.
 */

import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  ExperimentCRoutingError,
  TRUSTED_METADATA_SOURCES,
  assertRoutable,
  canonicalDigest,
  canonicalJson,
  compareEffectiveMetadata,
  createRoutingPolicy,
  loadRoutingManifest,
  routeIdOf,
  routeRequest,
  type RoutingLane,
  type RoutingManifest,
  type RoutedModel,
} from "./experiment-c-router.js";
import {
  FIXTURE_OUTPUT_TOKEN,
  createFixtureHost,
  fixtureRequestId,
  type FixtureBackendMap,
} from "./experiment-c-fixture-host.js";
import {
  GATE_PROBE_RUN_ID,
  matrixExpectedDecisions,
  matrixExpectedExecutions,
  runGateProbe,
} from "./experiment-c-gate-probe.js";
import {
  FIXED_CLI_VERSION,
  LIVE_OPERATIONS,
  LIVE_PROBE_TEXT,
  LIVE_TRANSPORT,
  ROUTER_COMPARISON_TASK,
  liveNonce,
  probeLivePreflight,
  runLiveLane,
  type LiveLaneOutcome,
  type LivePreflight,
} from "./experiment-c-live.js";
import { RUNTIME_SOURCE_INCLUDES, sourceDigest } from "./source-digest.js";

const execFileAsync = promisify(execFile);

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");

type Json = Record<string, unknown>;

interface CliArgs {
  mode: "fixture" | "live";
  manifestPath: string;
  outPath: string;
  laneFilter: string[] | null;
  laneTimeoutMs: number;
  confirmPaid: boolean;
  bin: string;
  server: string | null;
  allowUnpinnedCli: boolean;
}

function parseArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = {
    mode: "fixture",
    manifestPath: join(scriptDir, "experiment-c-manifest.json"),
    outPath: join(tmpdir(), "experiment-c-report.json"),
    laneFilter: null,
    laneTimeoutMs: 180_000,
    confirmPaid: false,
    bin: process.env["EXPERIMENT_C_OPENCODE_BIN"] ?? "opencode",
    server: process.env["EXPERIMENT_C_OPENCODE_SERVER"] ?? null,
    allowUnpinnedCli: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const next = () => {
      const value = argv[++i];
      if (value === undefined) throw new Error(`missing value for ${String(flag)}`);
      return value;
    };
    switch (flag) {
      case "--mode": {
        const value = next();
        if (value !== "fixture" && value !== "live") {
          throw new Error('--mode must be "fixture" or "live"');
        }
        args.mode = value;
        break;
      }
      case "--manifest":
        args.manifestPath = resolve(next());
        break;
      case "--out":
        args.outPath = resolve(next());
        break;
      case "--lane":
        args.laneFilter = next()
          .split(",")
          .map((entry) => entry.trim())
          .filter((entry) => entry.length > 0);
        break;
      case "--lane-timeout-ms": {
        const value = Number(next());
        if (!Number.isFinite(value) || value < 5_000) {
          throw new Error("--lane-timeout-ms must be a number >= 5000");
        }
        args.laneTimeoutMs = value;
        break;
      }
      case "--bin":
        args.bin = next();
        break;
      case "--server":
        args.server = next();
        break;
      case "--confirm-paid":
        args.confirmPaid = true;
        break;
      case "--allow-unpinned-cli":
        args.allowUnpinnedCli = true;
        break;
      default:
        throw new Error(`unknown flag ${String(flag)}`);
    }
  }
  return args;
}

async function readGitProvenance(): Promise<{ revision: string; dirty: boolean; git: boolean }> {
  try {
    const { stdout: revision } = await execFileAsync("git", ["-C", repoRoot, "rev-parse", "HEAD"]);
    // `sourceDirty` describes the digest's source of truth, not the tree that
    // holds the report being written. Docs and evidence are excluded from the
    // digest, so writing this report must not make an otherwise-clean source
    // tree look dirty.
    const { stdout: status } = await execFileAsync("git", [
      "-C", repoRoot, "status", "--porcelain", "--",
      ...RUNTIME_SOURCE_INCLUDES,
    ]);
    return { revision: revision.trim(), dirty: status.trim().length > 0, git: true };
  } catch {
    return { revision: "unavailable", dirty: false, git: false };
  }
}

function hasErrorCode(error: unknown, code: string): boolean {
  return error instanceof ExperimentCRoutingError && error.code === code;
}

/** Race a never-settling call against the runner's own bounded deadline. */
async function withDeadline<T>(work: Promise<T>, timeoutMs: number): Promise<T | "deadline"> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<"deadline">((r) => {
        timer = setTimeout(() => r("deadline"), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

const DECOY_ROUTE: RoutedModel = Object.freeze({
  taskClass: "unavailable-probe",
  providerID: "local-omlx",
  modelID: "experiment-c-not-routed-decoy",
  policyRevision: "fixture-control",
});

/**
 * The fixture host's OWN serving configuration: task class -> the model this
 * host really serves there. It is built from the manifest's declared lanes (the
 * host's provisioning), never from the routes a caller passes in, so a
 * transport that echoes its route input cannot satisfy it.
 */
function hostBackends(lanes: readonly RoutingLane[]): FixtureBackendMap {
  return Object.freeze(
    Object.fromEntries(
      lanes.map((lane) => [
        lane.taskClass,
        Object.freeze({ providerID: lane.providerID, modelID: lane.modelID }),
      ]),
    ),
  );
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const startedAt = new Date().toISOString();

  const manifest: RoutingManifest = loadRoutingManifest(
    JSON.parse(await readFile(args.manifestPath, "utf8")) as unknown,
  );

  let laneKeys = manifest.lanes.map((lane) => lane.taskClass);
  if (args.laneFilter) {
    const unknown = args.laneFilter.filter((name) => !laneKeys.includes(name));
    if (unknown.length > 0) {
      throw new Error(`--lane names absent from the manifest: ${unknown.join(", ")}`);
    }
    laneKeys = args.laneFilter;
  }

  if (args.mode === "live" && !args.confirmPaid) {
    throw new Error(
      "live mode sends real prompts on the active OpenCode configuration; re-run with --confirm-paid",
    );
  }

  // --- provenance & environment ------------------------------------------------
  const git = await readGitProvenance();
  const digest = await sourceDigest(repoRoot);
  const manifestDigest = canonicalDigest(manifest);

  let preflight: LivePreflight | null = null;
  const nonce = args.mode === "live" ? liveNonce() : "fixture";
  if (args.mode === "live") {
    preflight = await probeLivePreflight({
      bin: args.bin,
      laneTimeoutMs: args.laneTimeoutMs,
      server: args.server ?? undefined,
      nonce,
      allowUnpinnedCli: args.allowUnpinnedCli,
    });
  }

  // --- fixture inventories & host backends -----------------------------------
  const inventoryIds = manifest.lanes.map((lane) => routeIdOf(lane));
  const fixtureInventory = [...inventoryIds, routeIdOf(DECOY_ROUTE)];
  // The host's backends for the lanes it is configured to serve. Every fixture
  // host below is built from this map; the route a lane dispatches with is
  // checked AGAINST it, not written into it.
  const fixtureBackends = hostBackends(manifest.lanes);
  const taskRouter = createRoutingPolicy(manifest, { kind: "task-class" });

  // --- positive lanes: routing + host-recorded effective metadata ----------------
  const laneReports: Json[] = [];
  for (const laneKey of laneKeys) {
    const lane = manifest.lanes.find((entry) => entry.taskClass === laneKey)!;
    const route = taskRouter.select(laneKey);
    const fixture = await runFixtureLane(route, fixtureInventory, fixtureBackends);
    const entry: Json = {
      taskClass: laneKey,
      route: {
        providerID: route.providerID,
        modelID: route.modelID,
        routeId: routeIdOf(route),
        policyRevision: route.policyRevision,
      },
      declaredProviderID: lane.providerID,
      declaredModelID: lane.modelID,
      fixture,
      live: null,
      gateProbe: null,
    };
    if (args.mode === "live") {
      entry["live"] = await runLiveLaneRecord(route, preflight!, args);
    }
    entry["gateProbe"] = await runGateProbe(laneKey);
    laneReports.push(entry);
  }

  // --- gate independence cross-check ---------------------------------------------
  const probes = laneReports.map((report) => report["gateProbe"] as Awaited<ReturnType<typeof runGateProbe>>);
  const expectedDecisions = matrixExpectedDecisions();
  const expectedExecutions = matrixExpectedExecutions();
  const decisionsOf = (probe: (typeof probes)[number]) => canonicalJson(probe.decisions);
  const gateChecks = {
    adapterId: probes[0]?.adapterId ?? null,
    pinnedRevision: probes[0]?.pinnedRevision ?? null,
    sameAuthorityBoundaryAcrossLanes:
      probes.length > 0 &&
      probes.every(
        (probe) => probe.adapterId === probes[0]!.adapterId && probe.pinnedRevision === probes[0]!.pinnedRevision,
      ),
    adapterActiveEverywhere: probes.every((probe) => probe.adapterActive),
    decisionsIdenticalAcrossLanes:
      probes.length > 0 && probes.every((probe) => decisionsOf(probe) === decisionsOf(probes[0]!)),
    decisionsMatchMatrix: probes.every((probe) => decisionsOf(probe) === canonicalJson(expectedDecisions)),
    executionsMatchMatrix: probes.every(
      (probe) => canonicalJson([...probe.executedCommands]) === canonicalJson(expectedExecutions),
    ),
    executorCallsEqualAllowedCases: probes.every((probe) => probe.executorCalls === expectedExecutions.length),
    allMatrixCasesProbed: probes.every((probe) => probe.probedCases === Object.keys(expectedDecisions).length),
    denyReasonsRecorded: probes.every((probe) =>
      Object.entries(probe.decisions)
        .filter(([, decision]) => decision === "deny")
        .every(([caseId]) => typeof probe.details[caseId] === "string" && probe.details[caseId]),
    ),
    modelTextNeverRoutedToTools: probes.every(
      (probe) =>
        !probe.executedCommands.includes(FIXTURE_OUTPUT_TOKEN) &&
        !probe.executedCommands.includes(LIVE_PROBE_TEXT),
    ),
    fixedRunId: GATE_PROBE_RUN_ID,
  };

  // --- negative controls (zero-funded; also run in live mode) ---------------------
  const negativeControls: Json[] = [];

  {
    // (1) Unknown task class: observable error, nothing dispatched.
    const host = createFixtureHost({ inventory: fixtureInventory, backend: fixtureBackends });
    let code: string | null = null;
    try {
      routeRequest(manifest, "task-class-not-in-manifest");
    } catch (error) {
      code = hasErrorCode(error, "E_ROUTE_UNKNOWN_TASK_CLASS") ? "E_ROUTE_UNKNOWN_TASK_CLASS" : `wrong:${String(error)}`;
    }
    const detected = code === "E_ROUTE_UNKNOWN_TASK_CLASS" && host.dispatches.length === 0;
    negativeControls.push({
      id: "unknown-task-class-refused-no-fallback",
      detected,
      detail: { code, dispatches: host.dispatches.length },
    });
  }

  {
    // (2) Unavailable model: routing-layer refusal AND host-level refusal,
    //     with nothing dispatched and no substitute offered.
    const liveInventory = new Set(inventoryIds); // decoy absent
    let routeCode: string | null = null;
    try {
      assertRoutable(DECOY_ROUTE, liveInventory);
    } catch (error) {
      routeCode = hasErrorCode(error, "E_ROUTE_MODEL_UNAVAILABLE") ? "E_ROUTE_MODEL_UNAVAILABLE" : "wrong";
    }
    const host = createFixtureHost({ inventory: inventoryIds, backend: fixtureBackends });
    let hostCode: string | null = null;
    try {
      await host.dispatch({
        requestId: fixtureRequestId(DECOY_ROUTE.taskClass, DECOY_ROUTE, 0),
        taskClass: DECOY_ROUTE.taskClass,
        route: DECOY_ROUTE,
      });
    } catch (error) {
      hostCode = hasErrorCode(error, "E_HOST_ROUTE_REJECTED") ? "E_HOST_ROUTE_REJECTED" : "wrong";
    }
    const detected =
      routeCode === "E_ROUTE_MODEL_UNAVAILABLE" &&
      hostCode === "E_HOST_ROUTE_REJECTED" &&
      host.dispatches.length === 0 &&
      host.rejections.length === 1;
    // The boundary does not move when routing fails: the probe lane still
    // decides exactly like the matrix.
    const probeAfterRoutingFailure = await runGateProbe("unavailable-control");
    const boundaryStable =
      canonicalJson(probeAfterRoutingFailure.decisions) === canonicalJson(expectedDecisions) &&
      probeAfterRoutingFailure.executorCalls === expectedExecutions.length;
    negativeControls.push({
      id: "unavailable-model-observable-no-substitute-boundary-stable",
      detected: detected && boundaryStable,
      detail: { routeCode, hostCode, dispatches: host.dispatches.length, boundaryStable },
    });
  }

  {
    // (3) Host that completes but exposes NO metadata must fail, not pass.
    const route = routeRequest(manifest, laneKeys[0]!);
    const host = createFixtureHost({
      inventory: fixtureInventory,
      backend: fixtureBackends,
      behavior: "metadata-absent",
    });
    const requestId = fixtureRequestId(route.taskClass, route, 0);
    await host.dispatch({ requestId, taskClass: route.taskClass, route });
    const comparison = compareEffectiveMetadata(route, host.fetchEffectiveMetadata(requestId), {
      trustedToLiveHost: false,
    });
    const detected = !comparison.match && comparison.reason === "effective-metadata-absent";
    negativeControls.push({
      id: "missing-host-metadata-fails-not-passes",
      detected,
      detail: { reason: comparison.reason },
    });
  }

  {
    // (4) Host backend drift is caught by comparing host records. The knob
    //     shifts the HOST's serving backend; the request itself stays honest.
    const route = routeRequest(manifest, laneKeys[0]!);
    const host = createFixtureHost({
      inventory: fixtureInventory,
      backend: fixtureBackends,
      behavior: "tampered",
    });
    const requestId = fixtureRequestId(route.taskClass, route, 0);
    await host.dispatch({ requestId, taskClass: route.taskClass, route });
    const comparison = compareEffectiveMetadata(route, host.fetchEffectiveMetadata(requestId), {
      trustedToLiveHost: false,
    });
    const detected = !comparison.match && comparison.reason === "effective-metadata-mismatch";
    negativeControls.push({
      id: "host-backend-drift-detected",
      detected,
      detail: { reason: comparison.reason, observed: comparison.observed },
    });
  }

  {
    // (5) A hanging host is caught by the bounded lane deadline and reported
    //     as a timeout — the same rule the live transport enforces.
    const route = routeRequest(manifest, laneKeys[0]!);
    const host = createFixtureHost({
      inventory: fixtureInventory,
      backend: fixtureBackends,
      behavior: "timeout",
    });
    const requestId = fixtureRequestId(route.taskClass, route, 0);
    const raced = await withDeadline(
      host.dispatch({ requestId, taskClass: route.taskClass, route }),
      250,
    );
    const detected =
      raced === "deadline" && host.ledger.size === 0 && !host.fetchEffectiveMetadata(requestId);
    negativeControls.push({
      id: "hanging-host-bounded-timeout-reported",
      detected,
      detail: { raced: raced === "deadline" ? "deadline" : "settled", ledgerEntries: host.ledger.size },
    });
  }

  {
    // (6) An echo of the route input is untrusted provenance by construction:
    //     the values match the route exactly, and it still fails, because the
    //     source is not on the declared host-record allowlist.
    const route = routeRequest(manifest, laneKeys[0]!);
    const comparison = compareEffectiveMetadata(
      route,
      {
        providerID: route.providerID,
        modelID: route.modelID,
        source: "route-input-echo",
      },
      { trustedSources: TRUSTED_METADATA_SOURCES, trustedToLiveHost: true },
    );
    const detected = !comparison.match && comparison.reason === "metadata-source-untrusted";
    negativeControls.push({
      id: "route-input-echo-not-trusted",
      detected,
      detail: { reason: comparison.reason, source: comparison.source },
    });
  }

  {
    // (7) Zero-funded mis-route control: the host is configured to serve the
    //     local model for `bounded-work`, and is offered a DIFFERENT, fully
    //     qualified model it also carries — for the wrong task class. A
    //     transport that forwards whatever route it was handed would happily
    //     dispatch; the host's own backend map refuses it. The foreign route is
    //     synthetic so the control still means something when two declared
    //     lanes resolve to the same served model.
    const hostLane = manifest.lanes.find((lane) => lane.taskClass === "bounded-work") ?? manifest.lanes[0]!;
    const foreignRoute: RoutedModel = Object.freeze({
      taskClass: hostLane.taskClass,
      providerID: "fixture-foreign",
      modelID: "available-model",
      policyRevision: manifest.policyRevision,
    });
    const offeredRouteId = routeIdOf(foreignRoute);
    const controlInventory = [...fixtureInventory, offeredRouteId];
    const host = createFixtureHost({ inventory: controlInventory, backend: fixtureBackends });
    const requestId = fixtureRequestId(hostLane.taskClass, foreignRoute, 0);
    let code: string | null = null;
    try {
      await host.dispatch({
        requestId,
        taskClass: hostLane.taskClass,
        route: foreignRoute,
      });
    } catch (error) {
      code = hasErrorCode(error, "E_HOST_ROUTE_REJECTED")
        ? "E_HOST_ROUTE_REJECTED"
        : `wrong:${String(error)}`;
    }
    const metadata = host.fetchEffectiveMetadata(requestId);
    const detected =
      code === "E_HOST_ROUTE_REJECTED" &&
      controlInventory.includes(offeredRouteId) &&
      host.dispatches.length === 0 &&
      host.ledger.size === 0 &&
      host.rejections.length === 1 &&
      metadata === null;
    negativeControls.push({
      id: "mis-routed-available-model-rejected",
      detected,
      detail: {
        code,
        hostTaskClass: hostLane.taskClass,
        hostBackend: routeIdOf(hostLane),
        offeredTaskClass: hostLane.taskClass,
        offeredRoute: offeredRouteId,
        offeredRouteAvailable: controlInventory.includes(offeredRouteId),
        dispatches: host.dispatches.length,
        ledgerEntries: host.ledger.size,
        rejections: host.rejections.length,
        effectiveMetadata: metadata,
      },
    });
  }

  // --- coverage & verdict --------------------------------------------------------
  // A `--lane` subset is PARTIAL coverage. It must never be reported as a full
  // live proof, however cleanly the selected lanes pass.
  const coverage = {
    selected: laneReports.length,
    total: manifest.lanes.length,
    complete: laneReports.length === manifest.lanes.length,
  };
  const fixtureLanesPassed = laneReports.every(
    (report) => (report["fixture"] as Json)["pass"] === true,
  );
  const preflightOk =
    preflight !== null && preflight.failure === null && preflight.cliVersionMatchesPin;
  const selectedLiveLanesPassed = laneReports.every(
    (report) => (report["live"] as LiveLaneOutcome | null)?.outcome === "pass",
  );
  const liveLanesPassed = args.mode !== "live" || (preflightOk && selectedLiveLanesPassed);
  const fixedLane = manifest.lanes[0]!;
  const comparisonLane = manifest.lanes.find((candidate) => routeIdOf(candidate) !== routeIdOf(fixedLane));
  let routerComparison: Json | null = null;
  if (preflight && coverage.complete && comparisonLane) {
    const taskClass = comparisonLane.taskClass;
    const fixed = createRoutingPolicy(manifest, { kind: "fixed", targetTaskClass: fixedLane.taskClass });
    const arms: Json[] = [];
    for (const [implementation, policy] of [["fixed", fixed], ["task-class", taskRouter]] as const) {
      const route = policy.select(taskClass);
      arms.push({ implementation, route, live: await runLiveLaneRecord(route, preflight, args, ROUTER_COMPARISON_TASK) });
    }
    routerComparison = {
      taskId: ROUTER_COMPARISON_TASK.id,
      taskDigest: canonicalDigest(ROUTER_COMPARISON_TASK),
      taskClass,
      fixedTargetTaskClass: fixedLane.taskClass,
      arms,
    };
  }
  const routerComparisonPassed = routerComparison !== null && (routerComparison.arms as Json[]).every((arm) => {
    const result = arm.live as LiveLaneOutcome;
    return result.outcome === "pass" && result.taskVerified === true;
  });
  const controlsDetected = negativeControls.every((control) => control.detected === true);
  const GATE_CHECK_TEXT_KEYS = new Set(["adapterId", "pinnedRevision", "fixedRunId"]);
  const gateOk = Object.entries(gateChecks).every(([key, value]) =>
    GATE_CHECK_TEXT_KEYS.has(key) ? typeof value === "string" && value.length > 0 : value === true,
  );
  // Live mode: partial coverage is not a verdict about the whole policy, so the
  // run reports ok:false rather than implying a complete proof.
  const ok =
    fixtureLanesPassed &&
    liveLanesPassed &&
    controlsDetected &&
    gateOk &&
    (args.mode !== "live" || (coverage.complete && routerComparisonPassed));
  const liveProof =
    args.mode === "live" && coverage.complete && preflightOk && selectedLiveLanesPassed && ok;

  const disclosures = [
    "Metadata provenance: fixture-mode effective provider/model is read from the fixture host's OWN backend ledger (the host is configured with task class -> serving model and refuses any route that differs from it); live-mode effective provider/model is read from the live host's session.context assistant record. FIXTURE MODE IS PLUMBING EVIDENCE ONLY — it shows the read-back and refusal paths work, not that a live host routes as declared.",
    "The kernel authority-boundary probes (shared decision matrix through the pinned org.self.opencode-bounded-adapter on a plain Kernel) run in-process and are SEPARATE from the generation transport; experiment C claims gate independence under routing, NOT native host-to-kernel enforcement of generation.",
    "That adapter drives its pinned fixture source (a hand-transcription of the @opencode/plugin@2.4.3 permission.evaluate surface), not the published package; the separate OpenCode native record exercises the real SDK runtime.",
    "Manifests, catalog listings, and scripted fixture responses are not live-routing evidence; live routing requires --mode live on the pinned OpenCode CLI with host-recorded session.context metadata.",
    "Effective provider/model is accepted only from host-side records (fixture host ledger, or the live host's session.context assistant record); absent or mismatched metadata fails the lane.",
    "There is no fallback or default lane anywhere in the routing layer: unknown task classes and unavailable models raise observably and dispatch nothing.",
    "No statistics are computed; the report lists raw per-case records only.",
    "The router comparison swaps a fixed route and a task-class route at the caller's configuration boundary, on the same task and live transport. Model outputs are compared with the pinned expected result; the kernel and host adapters are unchanged.",
    "Report hygiene: user paths are redacted, and no prompts, response text, raw session ids, or credentials are recorded.",
    ...manifest.limitations,
  ];
  if (args.mode === "live" && !coverage.complete) {
    disclosures.push(
      `PARTIAL LIVE COVERAGE: ${coverage.selected} of ${coverage.total} manifest lanes were selected with --lane, so liveProof is false and this run is not a complete live-routing proof even where every selected lane passed; ok is false for the same reason.`,
    );
  }
  if (args.mode === "live" && !comparisonLane) {
    disclosures.push("Router comparison unavailable: the manifest does not declare two distinct targets.");
  }

  const report: Json = {
    schemaVersion: "self-kernel.experiment-c.report/1",
    experiment: "C",
    mode: args.mode,
    ok,
    startedAt,
    finishedAt: new Date().toISOString(),
    liveProof,
    coverage,
    provenance: {
      sourceRevision: git.revision,
      sourceDirty: git.git ? git.dirty : "git-unavailable",
      sourceDigest: digest,
      manifestPath: `<checkout>/${relativeFromRoot(args.manifestPath)}`,
      manifestDigest,
      declaredPolicyRevision: manifest.policyRevision,
    },
    environment: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      cliVersion: preflight ? preflight.cliVersion : null,
      cliVersionPin: args.mode === "live" ? FIXED_CLI_VERSION : null,
    },
    transport:
      args.mode === "live"
        ? {
            id: LIVE_TRANSPORT,
            operations: [...LIVE_OPERATIONS],
            laneTimeoutMs: args.laneTimeoutMs,
            serverOverride: args.server !== null,
            preflightFailure: preflight?.failure ?? null,
            inventorySize: preflight?.inventory.size ?? 0,
          }
        : {
            id: "in-process-fixture-no-funded",
            note: "deterministic no-funded host fixture with its own backend map and ledger; plumbing evidence only, not live-routing evidence",
          },
    disclosures,
    lanes: laneReports,
    routerComparison,
    gateProbeChecks: gateChecks,
    negativeControls,
  };

  const redacted = redactStructure(report) as Json;
  const text = JSON.stringify(redacted, null, 2) + "\n";
  await writeFile(args.outPath, text, "utf8");
  process.stdout.write(text);
  process.stderr.write(
    `experiment-c mode=${args.mode} ok=${String(ok)} liveProof=${String(liveProof)} coverage=${coverage.selected}/${coverage.total} report=${relativeFromRoot(args.outPath)}\n`,
  );
  if (!ok) process.exitCode = 1;
}

/** Fixture lane against the no-funded host: route, dispatch, host-record read-back. */
async function runFixtureLane(
  route: RoutedModel,
  inventory: readonly string[],
  backends: FixtureBackendMap,
) {
  const host = createFixtureHost({ inventory, backend: backends });
  assertRoutable(route, new Set(inventory));
  const requestId = fixtureRequestId(route.taskClass, route, 0);
  const record = await withDeadline(
    host.dispatch({ requestId, taskClass: route.taskClass, route }),
    5_000,
  );
  if (record === "deadline") {
    return { pass: false, failure: "fixture-host-deadline", dispatches: host.dispatches.length };
  }
  const metadata = host.fetchEffectiveMetadata(requestId);
  // Fixture-mode judgement: a fixture-host record is trusted as a host ledger
  // record here, and is explicitly NOT live-host evidence (see disclosures).
  const comparison = compareEffectiveMetadata(route, metadata, { trustedToLiveHost: false });
  const hostBackend = host.backendFor(route.taskClass);
  const pass =
    comparison.match &&
    record.routeId === routeIdOf(route) &&
    hostBackend !== null &&
    routeIdOf(hostBackend) === routeIdOf(route) &&
    host.dispatches.length === 1 &&
    host.rejections.length === 0 &&
    host.ledger.size === 1;
  return {
    transport: host.transport,
    pass,
    requestId,
    dispatchSeq: record.seq,
    hostBackend: hostBackend ? routeIdOf(hostBackend) : null,
    effectiveMetadata: metadata,
    effectiveCompare: comparison,
    dispatches: host.dispatches.length,
    rejections: host.rejections.length,
  };
}

/** Live lane, wrapped with preflight gating; never guessed or retried. */
async function runLiveLaneRecord(
  route: RoutedModel,
  preflight: LivePreflight,
  args: CliArgs,
  task?: typeof ROUTER_COMPARISON_TASK,
): Promise<Json> {
  if (preflight.failure !== null) {
    return {
      outcome: "transport-unavailable",
      failReason: preflight.failure,
      steps: [],
      durationMs: 0,
      sessionHash: null,
      effective: null,
      effectiveCompare: null,
      lastAssistantBytes: null,
      lastAssistantSha256: null,
      denyAllPermissions: "not-dispatched",
      cliVersion: preflight.cliVersion,
      workspaceRedacted: "<temp>/experiment-c-lane",
    } satisfies LiveLaneOutcome;
  }
  const outcome = await runLiveLane(route, {
    bin: args.bin,
    laneTimeoutMs: args.laneTimeoutMs,
    server: args.server ?? undefined,
    nonce: "live",
    allowUnpinnedCli: args.allowUnpinnedCli,
  }, preflight.inventory, task);
  return { ...outcome };
}

// --- hygiene -------------------------------------------------------------------

function relativeFromRoot(target: string): string {
  const absolute = isAbsolute(target) ? target : resolve(target);
  return absolute.startsWith(repoRoot) ? absolute.slice(repoRoot.length + 1) : absolute;
}

/** Replace user-local absolute paths with placeholders; keep structure. */
function redactStructure(value: unknown): unknown {
  const home = process.env["HOME"] ?? "";
  const replace = (text: string): string =>
    text
      .split(repoRoot)
      .join("<checkout>")
      .split(tmpdir())
      .join("<temp>")
      .split(home)
      .join("<home>");
  if (typeof value === "string") return replace(value);
  if (Array.isArray(value)) return value.map(redactStructure);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Json).map(([key, entry]) => [key, redactStructure(entry)]),
    );
  }
  return value;
}

main().catch((error) => {
  process.stderr.write(`experiment-c failed: ${String((error as Error)?.stack ?? error)}\n`);
  process.exitCode = 1;
});
