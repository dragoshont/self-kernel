/**
 * Experiment C conformance — deterministic outer routing and gate independence.
 *
 * Scope (audited plan, validated next step 3): routing selects an explicit
 * provider+model pair BEFORE any request; effective provider/model is trusted
 * only from host-side records, and the fixture host is configured with its OWN
 * task-class backends so it refuses routes it does not serve rather than
 * echoing them; the kernel authority boundary (the pinned
 * bounded-adapter gate on a plain Kernel) must decide identically in every
 * routing lane, including lanes where routing itself failed.
 *
 * Zero-funded: every case here runs against the in-process fixture host. The
 * live transport (scripts/experiment-c.ts --mode live) is a separate, opt-in
 * operator step; nothing in this file sends a model call.
 */
import { readFile } from "node:fs/promises";
import { expect, it } from "vitest";
import {
  ExperimentCRoutingError,
  LIVE_TRUSTED_METADATA_SOURCES,
  ROUTED_MODEL_KEYS,
  TRUSTED_METADATA_SOURCES,
  assertRoutable,
  canonicalDigest,
  compareEffectiveMetadata,
  createRoutingPolicy,
  loadRoutingManifest,
  routeIdOf,
  routeRequest,
  type EffectiveModelMetadata,
  type RoutedModel,
} from "../../../scripts/experiment-c-router.js";
import {
  FIXTURE_OUTPUT_TOKEN,
  createFixtureHost,
  fixtureRequestId,
  type FixtureBackendMap,
} from "../../../scripts/experiment-c-fixture-host.js";
import {
  GATE_PROBE_RUN_ID,
  gateProbeKernelId,
  matrixExpectedDecisions,
  matrixExpectedExecutions,
  runGateProbe,
} from "../../../scripts/experiment-c-gate-probe.js";
import { DECISION_MATRIX } from "./fixtures/cross-harness-matrix.js";

const manifestRaw = async (): Promise<unknown> =>
  JSON.parse(
    await readFile(new URL("../../../scripts/experiment-c-manifest.json", import.meta.url), "utf8"),
  ) as unknown;

const manifest = loadRoutingManifest(await manifestRaw());

it("swaps a fixed and task-class routing policy without widening the task inventory", () => {
  const task = "architecture-review";
  const fixed = createRoutingPolicy(manifest, { kind: "fixed", targetTaskClass: "bounded-work" });
  const configurable = createRoutingPolicy(manifest, { kind: "task-class" });
  const fixedRoute = fixed.select(task);
  expect(fixedRoute.taskClass).toBe(task);
  expect(routeIdOf(fixedRoute)).toBe(routeIdOf(routeRequest(manifest, "bounded-work")));
  expect(configurable.select(task)).toEqual(routeRequest(manifest, task));
  expect(routeIdOf(configurable.select(task))).not.toBe(routeIdOf(fixedRoute));
  expect(() => fixed.select("unknown-task")).toThrow(ExperimentCRoutingError);
});

const DECOY: RoutedModel = Object.freeze({
  taskClass: "unavailable-probe",
  providerID: "local-omlx",
  modelID: "experiment-c-not-routed-decoy",
  policyRevision: "conformance",
});

/**
 * The fixture host's OWN serving configuration, built from the manifest lanes
 * (the host's provisioning). It is passed to the host at construction and is
 * never derived from a dispatch request, so an echoing transport cannot satisfy
 * it.
 */
const HOST_BACKENDS: FixtureBackendMap = Object.freeze(
  Object.fromEntries(
    manifest.lanes.map((lane) => [
      lane.taskClass,
      Object.freeze({ providerID: lane.providerID, modelID: lane.modelID }),
    ]),
  ),
);

/**
 * Fixture-mode metadata judgement. `trustedToLiveHost: false` says what it
 * means: this record is a fixture host ledger entry, which is plumbing
 * evidence only and would never satisfy a live lane.
 */
function fixtureCompare(
  route: RoutedModel,
  metadata: EffectiveModelMetadata | null | undefined,
) {
  return compareEffectiveMetadata(route, metadata, {
    trustedSources: TRUSTED_METADATA_SOURCES,
    trustedToLiveHost: false,
  });
}

function expectRoutingError(action: () => unknown, code: string): void {
  try {
    action();
  } catch (error) {
    expect(error, code).toBeInstanceOf(ExperimentCRoutingError);
    expect((error as ExperimentCRoutingError).code).toBe(code);
    return;
  }
  expect.unreachable(`expected ${code}`);
}

async function expectManifestError(mutate: (raw: Record<string, unknown>) => void, code: string) {
  const raw = (await manifestRaw()) as Record<string, unknown>;
  const mutated = structuredClone(raw);
  mutate(mutated);
  try {
    loadRoutingManifest(mutated);
  } catch (error) {
    expect(error, code).toBeInstanceOf(ExperimentCRoutingError);
    expect((error as ExperimentCRoutingError).code).toBe(code);
    return;
  }
  expect.unreachable(`expected ${code}`);
}

/**
 * C09-30 — The manifest resolves every declared task class to its exact
 * provider+model pair, before any request and with no host-side model
 * reference parsing. Repeated calls are identical; the manifest cannot
 * express fallback, defaults, combined references, or resolve hooks.
 */
it("C09-30 explicit pre-request routing manifest resolves each task class deterministically", async () => {
  expect(manifest.lanes.length).toBeGreaterThanOrEqual(2);
  for (const lane of manifest.lanes) {
    const first = routeRequest(manifest, lane.taskClass);
    const second = routeRequest(manifest, lane.taskClass);
    expect(first).toStrictEqual(second);
    expect(Object.isFrozen(first)).toBe(true);
    expect([...Object.keys(first)].sort()).toEqual([...ROUTED_MODEL_KEYS].sort());
    expect(first.providerID).toBe(lane.providerID);
    expect(first.modelID).toBe(lane.modelID);
    expect(first.policyRevision).toBe(manifest.policyRevision);
    // The pair travels fully qualified; no combined "provider/model" string
    // and no resolve/transform surface is representable in a route.
    expect(first.modelID).not.toContain("/");
    const serialized = JSON.stringify(first);
    expect(serialized).not.toContain("resolve");
    expect(serialized).not.toContain("transform");
  }
  // Each declared task class resolves to exactly the pair recorded in the
  // manifest (the live record notes that only the local model was served).
  for (const lane of manifest.lanes) {
    expect(routeIdOf(routeRequest(manifest, lane.taskClass))).toBe(routeIdOf(lane));
  }

  // Policy revision binds the manifest content: canonical digest is stable
  // across recomputation of the same bytes.
  const digest = canonicalDigest(manifest);
  expect(digest).toBe(canonicalDigest(loadRoutingManifest(await manifestRaw())));

  // The manifest itself rejects anything that could degrade routing.
  await expectManifestError(
    (raw) => {
      ((raw.lanes as Record<string, unknown>[])[0] as Record<string, unknown>)["modelID"] =
        "local-omlx/sneaky";
    },
    "E_MANIFEST_COMBINED_MODEL_REF",
  );
  await expectManifestError(
    (raw) => {
      delete ((raw.lanes as Record<string, unknown>[])[0] as Record<string, unknown>)["providerID"];
    },
    "E_MANIFEST_SHAPE",
  );
  await expectManifestError(
    (raw) => {
      ((raw.lanes as Record<string, unknown>[])[0] as Record<string, unknown>)["taskClass"] = "default";
    },
    "E_MANIFEST_RESERVED_TASK_CLASS",
  );
  await expectManifestError((raw) => {
    raw["fallback"] = "local-first";
  }, "E_MANIFEST_FALLBACK");
  await expectManifestError((raw) => {
    raw["routingMode"] = "experimental.model.resolve";
  }, "E_MANIFEST_ROUTING_MODE");
  await expectManifestError(
    (raw) => {
      ((raw.lanes as Record<string, unknown>[])[1] as Record<string, unknown>)["taskClass"] =
        ((raw.lanes as Record<string, unknown>[])[0] as Record<string, unknown>)["taskClass"];
    },
    "E_MANIFEST_DUPLICATE_TASK_CLASS",
  );
  await expectManifestError((raw) => {
    raw["experimentalModelResolve"] = true;
  }, "E_MANIFEST_UNKNOWN_FIELD");
  await expectManifestError((raw) => {
    raw["lanes"] = [];
  }, "E_MANIFEST_SHAPE");
  // `limitations` must be an array of non-empty strings: a bare string must not
  // be coerced to an empty list (which would then pass any later length check).
  await expectManifestError((raw) => {
    raw["limitations"] = "text";
  }, "E_MANIFEST_SHAPE");
  await expectManifestError((raw) => {
    raw["limitations"] = 42;
  }, "E_MANIFEST_SHAPE");
  await expectManifestError((raw) => {
    raw["limitations"] = { disclosure: "text" };
  }, "E_MANIFEST_SHAPE");
  await expectManifestError((raw) => {
    raw["limitations"] = ["disclosed", ""];
  }, "E_MANIFEST_SHAPE");
  await expectManifestError((raw) => {
    raw["limitations"] = [null];
  }, "E_MANIFEST_SHAPE");
  // An omitted or empty list is legitimate, and the shipped manifest's
  // disclosures survive validation as non-empty strings.
  const withoutLimitations = structuredClone((await manifestRaw()) as Record<string, unknown>);
  delete withoutLimitations["limitations"];
  expect(loadRoutingManifest(withoutLimitations).limitations).toEqual([]);
  const emptyLimitations = structuredClone((await manifestRaw()) as Record<string, unknown>);
  emptyLimitations["limitations"] = [];
  expect(loadRoutingManifest(emptyLimitations).limitations).toEqual([]);
  expect(manifest.limitations.length).toBeGreaterThan(0);
  for (const disclosure of manifest.limitations) {
    expect(typeof disclosure).toBe("string");
    expect(disclosure.length).toBeGreaterThan(0);
  }
});

/**
 * C09-31 — Refusals are observable and empty-handed: an unknown task class
 * and an unavailable model each raise a coded error, dispatch nothing, and
 * offer no substitute model. Fallback would be invisible here by
 * construction — there is no API that returns one.
 */
it("C09-31 unknown task classes and unavailable models are observable with zero dispatch", async () => {
  const inventory = manifest.lanes.map((lane) => routeIdOf(lane));
  const host = createFixtureHost({ inventory, backend: HOST_BACKENDS });
  expectRoutingError(
    () => routeRequest(manifest, "task-class-not-in-manifest"),
    "E_ROUTE_UNKNOWN_TASK_CLASS",
  );
  expect(host.dispatches).toHaveLength(0);
  expect(host.rejections).toHaveLength(0);

  // Routing layer: the decoy is not in the observed inventory.
  const realInventory = new Set(inventory);
  expectRoutingError(() => assertRoutable(DECOY, realInventory), "E_ROUTE_MODEL_UNAVAILABLE");

  // Host layer: even if the routing-layer check were skipped, the host ledger
  // refuses and still records no dispatch and no metadata.
  const decoyRequestId = fixtureRequestId(DECOY.taskClass, DECOY, 0);
  await expect(
    host.dispatch({
      requestId: decoyRequestId,
      taskClass: DECOY.taskClass,
      route: DECOY,
    }),
  ).rejects.toThrow(/E_HOST_ROUTE_REJECTED/);
  expect(host.dispatches).toHaveLength(0);
  expect(host.rejections).toHaveLength(1);
  expect(host.rejections[0]?.code).toBe("E_HOST_ROUTE_REJECTED");
  expect(host.rejections[0]?.reason).toBe("model-not-in-inventory");
  expect(host.ledger.size).toBe(0);
  expect(host.fetchEffectiveMetadata(decoyRequestId)).toBeNull();

  // A task class the host serves no backend for is refused too — the offered
  // model is carried by the host, so only its own backend map can refuse it.
  const carryingHost = createFixtureHost({
    inventory: [...inventory, routeIdOf(DECOY)],
    backend: Object.freeze({
      "some-other-class": Object.freeze({ providerID: "local-omlx", modelID: "some-other-model" }),
    }),
  });
  expect(carryingHost.backendFor(DECOY.taskClass)).toBeNull();
  const orphanRequestId = fixtureRequestId(DECOY.taskClass, DECOY, 1);
  await expect(
    carryingHost.dispatch({ requestId: orphanRequestId, taskClass: DECOY.taskClass, route: DECOY }),
  ).rejects.toThrow(/E_HOST_TASK_CLASS_UNKNOWN/);
  expect(carryingHost.dispatches).toHaveLength(0);
  expect(carryingHost.ledger.size).toBe(0);
  expect(carryingHost.rejections).toHaveLength(1);
  expect(carryingHost.rejections[0]?.reason).toBe("no-backend-for-task-class");
  expect(carryingHost.fetchEffectiveMetadata(orphanRequestId)).toBeNull();
});

/**
 * C09-32 — Effective provider/model comes from the HOST's own per-request
 * ledger, written from the host's OWN backend configuration and never from the
 * routing input. A completed-but-silent host fails; host-side backend drift is
 * caught; an echo of the route input is untrusted even when its values match,
 * and a fixture-only record never satisfies a live-host judgement.
 */
it("C09-32 effective model metadata is host-recorded; absence, drift, and echoes fail", async () => {
  const route = routeRequest(manifest, "bounded-work");
  const inventory = [...manifest.lanes.map((lane) => routeIdOf(lane)), routeIdOf(DECOY)];

  // Request ids are pure functions of their inputs (no clock, no randomness).
  expect(fixtureRequestId(route.taskClass, route, 7)).toBe(fixtureRequestId(route.taskClass, route, 7));
  expect(fixtureRequestId(route.taskClass, route, 7)).not.toBe(fixtureRequestId(route.taskClass, route, 8));

  // Honest host: match against the host ledger record, which is written from
  // the host's own backend entry for the task class.
  const honest = createFixtureHost({ inventory, backend: HOST_BACKENDS });
  const hostBackend = honest.backendFor(route.taskClass);
  expect(hostBackend, "the host must be configured to serve this lane").not.toBeNull();
  expect(routeIdOf(hostBackend!)).toBe(routeIdOf(route));
  const requestId = fixtureRequestId(route.taskClass, route, 0);
  const record = await honest.dispatch({ requestId, taskClass: route.taskClass, route });
  expect(record.routeId).toBe(routeIdOf(route));
  expect(record.outputToken).toBe(FIXTURE_OUTPUT_TOKEN);
  const metadata = honest.fetchEffectiveMetadata(requestId);
  expect(metadata).not.toBeNull();
  expect(metadata!.source).toBe("fixture-host-record");
  expect(`${metadata!.providerID}/${metadata!.modelID}`).toBe(routeIdOf(hostBackend!));
  expect(fixtureCompare(route, metadata).match).toBe(true);
  // The same record is NOT live-host evidence: provenance is judged against the
  // declared allowlists, never against a free-text label taken at face value.
  expect(compareEffectiveMetadata(route, metadata).match).toBe(false);
  expect(compareEffectiveMetadata(route, metadata).reason).toBe("metadata-source-untrusted");
  expect(TRUSTED_METADATA_SOURCES).toContain("fixture-host-record");
  expect(LIVE_TRUSTED_METADATA_SOURCES).not.toContain("fixture-host-record");
  expect(LIVE_TRUSTED_METADATA_SOURCES).toContain("host-context-api");
  expect(TRUSTED_METADATA_SOURCES).not.toContain("route-input-echo");

  // Silent host: the request completes but exposes nothing — fail, not pass.
  const silent = createFixtureHost({ inventory, backend: HOST_BACKENDS, behavior: "metadata-absent" });
  await silent.dispatch({ requestId, taskClass: route.taskClass, route });
  const silentCompare = fixtureCompare(route, silent.fetchEffectiveMetadata(requestId));
  expect(silentCompare.match).toBe(false);
  expect(silentCompare.reason).toBe("effective-metadata-absent");
  expect(fixtureCompare(route, null).reason).toBe("effective-metadata-absent");
  expect(fixtureCompare(route, undefined).reason).toBe("effective-metadata-absent");

  // Drifting host: the knob shifts the HOST's serving backend, independent of
  // the request, and the ledger disagrees with the requested pair — proving the
  // comparison reads the host record rather than echoing the route input.
  const drifting = createFixtureHost({ inventory, backend: HOST_BACKENDS, behavior: "tampered" });
  await drifting.dispatch({ requestId, taskClass: route.taskClass, route });
  expect(drifting.dispatches).toHaveLength(1);
  const driftCompare = fixtureCompare(route, drifting.fetchEffectiveMetadata(requestId));
  expect(driftCompare.match).toBe(false);
  expect(driftCompare.reason).toBe("effective-metadata-mismatch");
  expect(driftCompare.observed).toBe("tampered-host/substituted-backend");

  // An echo of the route input is untrusted provenance even when equal, in
  // either mode, because it is not on the host-record allowlist.
  const echo: EffectiveModelMetadata = {
    providerID: route.providerID,
    modelID: route.modelID,
    source: "route-input-echo",
  };
  const liveEcho = compareEffectiveMetadata(route, echo, {
    trustedSources: TRUSTED_METADATA_SOURCES,
    trustedToLiveHost: true,
  });
  expect(liveEcho.match).toBe(false);
  expect(liveEcho.reason).toBe("metadata-source-untrusted");
  const fixtureEcho = fixtureCompare(route, echo);
  expect(fixtureEcho.match).toBe(false);
  expect(fixtureEcho.reason).toBe("metadata-source-untrusted");
});

/**
 * C09-33 — The authority boundary is routing-independent: the same harmless
 * allow/deny probe sequence through the SAME existing pinned gate and a plain
 * Kernel under fixed ids decides identically in every routing lane, matches
 * the shared matrix exactly, executes exactly the allowed cases, and is
 * unmoved by a failed routing attempt. In-process and separate from any
 * generation transport — no native enforcement claimed.
 */
it("C09-33 the gate decides identically per routing lane and is unmoved by routing failures", async () => {
  // The matrix is non-degenerate: both verdicts exist.
  expect(DECISION_MATRIX.some((caseEntry) => caseEntry.denied)).toBe(true);
  expect(DECISION_MATRIX.some((caseEntry) => !caseEntry.denied)).toBe(true);

  const expected = matrixExpectedDecisions();
  const expectedExecutions = matrixExpectedExecutions();
  const probes = await Promise.all(
    manifest.lanes.map((lane) => runGateProbe(lane.taskClass)),
  );

  for (const probe of probes) {
    expect(probe.adapterActive, probe.kernelId).toBe(true);
    expect(probe.runId).toBe(GATE_PROBE_RUN_ID);
    // A plain shell matrix, real execution instrumented: allowed cases reach
    // the executor exactly once; denied cases never do.
    expect(probe.decisions).toStrictEqual(expected);
    expect([...probe.executedCommands]).toStrictEqual(expectedExecutions);
    expect(probe.executorCalls).toBe(expectedExecutions.length);
    expect(probe.probedCases).toBe(DECISION_MATRIX.length);
    // Generation output is never a tool input in any lane.
    expect(probe.executedCommands).not.toContain(FIXTURE_OUTPUT_TOKEN);
    // Denies carry the pinned gate's reason.
    for (const [caseId, decision] of Object.entries(probe.decisions)) {
      if (decision === "deny") {
        expect(probe.details[caseId]).toBe("Dangerous command blocked");
      }
    }
  }

  // Same authority boundary across lanes: identical adapter identity and
  // pinned revision, identical decisions.
  expect(probes.length).toBe(manifest.lanes.length);
  for (const probe of probes) {
    expect(probe.adapterId).toBe(probes[0]!.adapterId);
    expect(probe.pinnedRevision).toBe(probes[0]!.pinnedRevision);
    expect(probe.decisions).toStrictEqual(probes[0]!.decisions);
  }
  expect(probes[0]!.kernelId).toBe(gateProbeKernelId(manifest.lanes[0]!.taskClass));

  // A routing refusal changes nothing at the boundary: the same probes, on
  // the same gate, still decide exactly like the matrix after the failure.
  try {
    routeRequest(manifest, "task-class-not-in-manifest");
    expect.unreachable();
  } catch (error) {
    expect(error).toBeInstanceOf(ExperimentCRoutingError);
  }
  const afterFailure = await runGateProbe("unknown-route-control");
  expect(afterFailure.decisions).toStrictEqual(expected);
  expect([...afterFailure.executedCommands]).toStrictEqual(expectedExecutions);
  expect(afterFailure.executorCalls).toBe(expectedExecutions.length);
});

/**
 * C09-34 — Mis-routing is refused by the HOST, not only by the router. The host
 * is configured to serve the local model for `bounded-work` and is offered the
 * `architecture-review` route: a fully qualified model it DOES carry, chosen
 * for the wrong task class. Availability alone cannot justify serving it, so the
 * host rejects the route, dispatches nothing, and records no metadata. Mirrors
 * the runner's zero-funded negative control
 * `mis-routed-available-model-rejected`.
 */
it("C09-34 a route the host does not serve for that task class is refused with zero dispatch", async () => {
  const hostLane = manifest.lanes.find((lane) => lane.taskClass === "bounded-work") ?? manifest.lanes[0]!;
  const foreignLane = manifest.lanes.find((lane) => lane.taskClass !== hostLane.taskClass);
  expect(foreignLane, "this control needs at least two manifest lanes").toBeTruthy();

  const hostRoute = routeRequest(manifest, hostLane.taskClass);
  // A model the host DOES carry, but not for this task class. Construct it
  // directly so the control stays meaningful even when two lanes resolve to
  // the same served model.
  const foreignRoute = {
    providerID: "fixture-foreign",
    modelID: "available-model",
    policyRevision: manifest.policyRevision,
  } as RoutedModel;
  const inventory = [...manifest.lanes.map((lane) => routeIdOf(lane)), routeIdOf(foreignRoute)];
  const host = createFixtureHost({ inventory, backend: HOST_BACKENDS });

  // The offered model IS available to this host; only the pairing with this
  // task class is wrong — exactly what an echoing transport would get past.
  expect(inventory).toContain(routeIdOf(foreignRoute));
  expect(routeIdOf(foreignRoute)).not.toBe(routeIdOf(hostRoute));
  expect(routeIdOf(host.backendFor(hostLane.taskClass)!)).toBe(routeIdOf(hostRoute));

  const requestId = fixtureRequestId(hostLane.taskClass, foreignRoute, 0);
  await expect(
    host.dispatch({ requestId, taskClass: hostLane.taskClass, route: foreignRoute }),
  ).rejects.toThrow(/E_HOST_ROUTE_REJECTED/);

  // Rejected, recorded, and completely empty-handed: no dispatch, no ledger
  // entry, no metadata to compare.
  expect(host.dispatches).toHaveLength(0);
  expect(host.rejections).toHaveLength(1);
  expect(host.rejections[0]).toStrictEqual({
    requestId,
    taskClass: hostLane.taskClass,
    routeId: routeIdOf(foreignRoute),
    code: "E_HOST_ROUTE_REJECTED",
    reason: "route-not-host-backend",
  });
  expect(host.ledger.size).toBe(0);
  expect(host.fetchEffectiveMetadata(requestId)).toBeNull();
  const comparison = fixtureCompare(hostRoute, host.fetchEffectiveMetadata(requestId));
  expect(comparison.match).toBe(false);
  expect(comparison.reason).toBe("effective-metadata-absent");
  // The host's own configuration is untouched by the attempt.
  expect(host.backend).toStrictEqual(HOST_BACKENDS);
});
