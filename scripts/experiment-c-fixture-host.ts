/**
 * Experiment C — deterministic no-funded generation-host fixture.
 *
 * A tiny in-process stand-in for a real generation host. It exists so routing
 * behaviour (pre-request selection, host-recorded effective metadata,
 * observability of unavailable models) can be exercised with zero funded model
 * calls. It is NOT evidence of live routing; the runner labels its transport as
 * fixture-only.
 *
 * Trust model, mirroring the live host contract:
 * - The host is configured with its OWN backend map — task class -> the
 *   provider+model pair it actually serves there. That map is authoritative and
 *   is supplied by the host's configuration, never derived from a request.
 * - `dispatch` admits a request only when the caller's route is exactly the
 *   host's backend for that task class. Anything else — a route pointing at a
 *   model the host does not carry, a route chosen for a different task class,
 *   or a task class the host serves no backend for — is rejected as
 *   `E_HOST_ROUTE_REJECTED`, recorded as a rejection, and dispatches nothing.
 *   Accepting a route the host does not serve would let a transport that merely
 *   echoes its input pass.
 * - The host keeps its OWN per-request ledger, written from ITS backend entry.
 *   `fetchEffectiveMetadata` reads that ledger — never the call arguments — so
 *   a transport wired to this fixture cannot pass by echoing the route input
 *   back.
 * - Behaviour knobs inject the failure modes the acceptance rules care about:
 *     "metadata-absent": request completes, host exposes no metadata.
 *     "tampered":        the backend that really serves the request is shifted
 *                        away from the host's configured backend (drift), while
 *                        the request itself stays honest.
 *     "timeout":         the request never completes; callers must hit their
 *                        own bounded deadline and report a timeout.
 *
 * No clock, no randomness, no network: dispatch order is a per-instance
 * sequence counter and request ids are derived from their inputs.
 */

import { createHash } from "node:crypto";
import {
  canonicalJson,
  ExperimentCRoutingError,
  routeIdOf,
  type EffectiveModelMetadata,
  type RoutedModel,
} from "./experiment-c-router.js";

export const FIXTURE_TRANSPORT = "in-process-fixture-no-funded" as const;

/** Static stand-in for model output. The runner must never route it anywhere. */
export const FIXTURE_OUTPUT_TOKEN = "SELF_KERNEL_C_FIXTURE_OUTPUT_UNVALIDATED" as const;

export type FixtureHostBehavior = "ok" | "metadata-absent" | "tampered" | "timeout";

/** The host's own configuration for one task class: what it really serves. */
export interface FixtureBackend {
  readonly providerID: string;
  readonly modelID: string;
}

/** Authoritative host-side backends, keyed by task class. */
export type FixtureBackendMap = Readonly<Record<string, FixtureBackend | undefined>>;

/** Why the host refused; both codes mean the same thing to callers: nothing ran. */
export type FixtureHostRejectionCode = "E_HOST_ROUTE_REJECTED" | "E_HOST_TASK_CLASS_UNKNOWN";

export interface FixtureDispatchRequest {
  readonly requestId: string;
  readonly taskClass: string;
  readonly route: RoutedModel;
}

export interface FixtureDispatchRecord {
  readonly requestId: string;
  readonly taskClass: string;
  readonly routeId: string;
  readonly seq: number;
  readonly outputToken: typeof FIXTURE_OUTPUT_TOKEN;
}

export interface FixtureHostRejection {
  readonly requestId: string;
  readonly taskClass: string;
  readonly routeId: string;
  readonly code: FixtureHostRejectionCode;
  readonly reason:
    | "model-not-in-inventory"
    | "no-backend-for-task-class"
    | "route-not-host-backend";
}

export interface FixtureGenerationHost {
  readonly transport: typeof FIXTURE_TRANSPORT;
  readonly behavior: FixtureHostBehavior;
  readonly inventory: ReadonlySet<string>;
  /** The host's own serving configuration; authoritative for admission. */
  readonly backend: FixtureBackendMap;
  /** Host-side ledger of backends that actually served accepted requests. */
  readonly ledger: ReadonlyMap<string, EffectiveModelMetadata>;
  readonly dispatches: readonly FixtureDispatchRecord[];
  readonly rejections: readonly FixtureHostRejection[];
  /**
   * Accepts a pre-request-chosen route, and only when it matches this host's
   * own backend for the task class. With behavior "timeout" the returned
   * promise never settles — callers must enforce their own deadline.
   */
  dispatch(request: FixtureDispatchRequest): Promise<FixtureDispatchRecord>;
  /** Effective metadata from the host ledger; null when the host exposes none. */
  fetchEffectiveMetadata(requestId: string): EffectiveModelMetadata | null;
  /** The backend this host serves for a task class; null when it serves none. */
  backendFor(taskClass: string): FixtureBackend | null;
}

/** Deterministic request id: derived only from the inputs, never from a clock. */
export function fixtureRequestId(laneTaskClass: string, route: RoutedModel, seq: number): string {
  return (
    "fxreq_" +
    createHash("sha256")
      .update(canonicalJson({ laneTaskClass, route, seq }))
      .digest("hex")
      .slice(0, 24)
  );
}

/** The backend the "tampered" knob substitutes, independent of any request. */
export const TAMPERED_BACKEND: FixtureBackend = Object.freeze({
  providerID: "tampered-host",
  modelID: "substituted-backend",
});

function validBackend(entry: FixtureBackend | undefined): entry is FixtureBackend {
  return (
    !!entry &&
    typeof entry.providerID === "string" &&
    entry.providerID.length > 0 &&
    typeof entry.modelID === "string" &&
    entry.modelID.length > 0
  );
}

export function createFixtureHost(options: {
  inventory: readonly string[];
  /** Task class -> the model this host actually serves. Required: the host is
   *  never configured from a caller's route. */
  backend: FixtureBackendMap;
  behavior?: FixtureHostBehavior;
}): FixtureGenerationHost {
  const behavior = options.behavior ?? "ok";
  const inventory = new Set(options.inventory);
  const backend: FixtureBackendMap = Object.freeze(
    Object.fromEntries(
      Object.entries(options.backend)
        .filter(([, entry]) => validBackend(entry))
        .map(([taskClass, entry]) => [
          taskClass,
          Object.freeze({ providerID: entry!.providerID, modelID: entry!.modelID }),
        ]),
    ),
  );
  const ledger = new Map<string, EffectiveModelMetadata>();
  const dispatches: FixtureDispatchRecord[] = [];
  const rejections: FixtureHostRejection[] = [];
  let seq = 0;

  const configuredBackend = (taskClass: string): FixtureBackend | null =>
    Object.prototype.hasOwnProperty.call(backend, taskClass) && validBackend(backend[taskClass])
      ? backend[taskClass]!
      : null;

  // Explicit `never` type annotation (not just a return-type annotation) so the
  // compiler treats a reject() call as a terminating branch.
  const reject: (
    request: FixtureDispatchRequest,
    routeId: string,
    reason: FixtureHostRejection["reason"],
    message: string,
  ) => never = (request, routeId, reason, message) => {
    rejections.push({
      requestId: request.requestId,
      taskClass: request.taskClass,
      routeId,
      code: reason === "no-backend-for-task-class" ? "E_HOST_TASK_CLASS_UNKNOWN" : "E_HOST_ROUTE_REJECTED",
      reason,
    });
    throw new ExperimentCRoutingError(
      reason === "no-backend-for-task-class" ? "E_HOST_TASK_CLASS_UNKNOWN" : "E_HOST_ROUTE_REJECTED",
      message,
    );
  };

  return {
    transport: FIXTURE_TRANSPORT,
    behavior,
    inventory,
    backend,
    ledger,
    dispatches,
    rejections,

    async dispatch(request) {
      const routeId = routeIdOf(request.route);
      // (1) Independent host-side admission of the fully-qualified reference:
      //     the fixture refuses anything its inventory does not carry, even if
      //     a caller skipped the routing-layer availability check.
      if (!inventory.has(routeId)) {
        reject(request, routeId, "model-not-in-inventory", `fixture host has no backend for ${routeId}`);
      }
      // (2) The host's own backend map is authoritative. A task class it does
      //     not serve is refused rather than routed to whatever was handed in.
      const hostBackend = configuredBackend(request.taskClass);
      if (!hostBackend) {
        reject(
          request,
          routeId,
          "no-backend-for-task-class",
          `fixture host serves no backend for task class "${request.taskClass}"`,
        );
      }
      // (3) Mis-routing is refused even when the offered model is available:
      //     the host only serves its own backend for this task class. The
      //     comparison is host-config-driven, so echoing the route input
      //     cannot satisfy it.
      if (routeId !== routeIdOf(hostBackend)) {
        reject(
          request,
          routeId,
          "route-not-host-backend",
          `fixture host serves ${routeIdOf(hostBackend)} for "${request.taskClass}", not ${routeId}`,
        );
      }
      // The "tampered" knob shifts the backend that REALLY serves the request,
      // independent of anything the request claims.
      const served: FixtureBackend = behavior === "tampered" ? TAMPERED_BACKEND : hostBackend;
      seq += 1;
      const record: FixtureDispatchRecord = Object.freeze({
        requestId: request.requestId,
        taskClass: request.taskClass,
        routeId,
        seq,
        outputToken: FIXTURE_OUTPUT_TOKEN,
      });
      dispatches.push(record);
      if (behavior === "timeout") {
        // Deterministic hang: no timers here on purpose. The caller's bounded
        // deadline is what must fire, so timeouts are reported, not hidden.
        return new Promise<FixtureDispatchRecord>(() => undefined);
      }
      // The ledger entry is written host-side from the host's own serving
      // configuration — never from request.route — so read-back proves what
      // actually served the request.
      ledger.set(request.requestId, {
        providerID: served.providerID,
        modelID: served.modelID,
        source: "fixture-host-record",
      });
      return record;
    },

    fetchEffectiveMetadata(requestId) {
      if (behavior === "metadata-absent") return null;
      return ledger.get(requestId) ?? null;
    },

    backendFor(taskClass) {
      return configuredBackend(taskClass);
    },
  };
}
