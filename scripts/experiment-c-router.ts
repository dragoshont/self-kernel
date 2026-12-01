/**
 * Experiment C — deterministic outer-routing core.
 *
 * Task-class routing with an EXPLICIT pre-request provider+model choice. The
 * audited plan (self-kernel-research/docs/adversarial-review.md, validated next
 * step 3) rules out native cross-provider switching: the OpenCode V2 plugin
 * surface limits `experimental.model.resolve` to the current provider and
 * `ctx.model.transform` only edits model candidates. So the routing decision
 * here is made BEFORE any request is dispatched, from a checked-in manifest,
 * and is a pure lookup: no clock, no randomness, no network, no fallback lane,
 * and no default lane.
 *
 * Fail-closed rules enforced by this module:
 * - The manifest must carry fully qualified `providerID` + `modelID` per lane.
 *   A combined "provider/model" string in `modelID` is rejected, because
 *   accepting it would hand model-reference parsing back to the host and
 *   re-open the cross-provider resolve question this experiment excludes.
 * - Unknown task classes raise E_ROUTE_UNKNOWN_TASK_CLASS. Nothing is
 *   dispatched and no substitute model is returned.
 * - A route whose `providerID/modelID` id is not in the observed inventory
 *   raises E_ROUTE_MODEL_UNAVAILABLE. Availability is an OBSERVABILITY check
 *   in the routing layer only; it never touches the kernel gate, and it must
 *   not be retried with a different model.
 * - Effective-model metadata is trusted only when it comes from a host-side
 *   record (fixture host ledger, CLI stream metadata, or the host's
 *   session-context API). An echo of the route input is NOT evidence. Which
 *   provenance tags are host-side at all, and which of them the LIVE host
 *   exposes, are explicit caller-declared allowlists — a mutable free-text
 *   label is never trusted on its own.
 */

import { createHash } from "node:crypto";

export const ROUTING_MANIFEST_SCHEMA = "self-kernel.experiment-c.manifest/1" as const;
export const ROUTING_MODE = "explicit-pre-request" as const;
export const NO_FALLBACK = "none" as const;

/** Fields a route may ever carry. Nothing model-resolving is representable. */
export const ROUTED_MODEL_KEYS = [
  "taskClass",
  "providerID",
  "modelID",
  "policyRevision",
] as const;

export type MetadataSource =
  | "fixture-host-record"
  | "host-message-metadata"
  | "host-context-api"
  /** Provenance tag transports use if (and only if) they merely echo input. */
  | "route-input-echo";

export interface RoutedModel {
  readonly taskClass: string;
  readonly providerID: string;
  readonly modelID: string;
  readonly policyRevision: string;
}

export interface EffectiveModelMetadata {
  readonly providerID: string;
  readonly modelID: string;
  readonly source: MetadataSource;
}

export interface RoutingLane {
  readonly taskClass: string;
  readonly providerID: string;
  readonly modelID: string;
  readonly note?: string;
}

export interface RoutingManifest {
  readonly schemaVersion: typeof ROUTING_MANIFEST_SCHEMA;
  readonly experiment: "C";
  readonly policyRevision: string;
  readonly routingMode: typeof ROUTING_MODE;
  readonly fallback: typeof NO_FALLBACK;
  readonly lanes: readonly RoutingLane[];
  readonly limitations: readonly string[];
}

export class ExperimentCRoutingError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "ExperimentCRoutingError";
  }
}

const TASK_CLASS_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const PROVIDER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Reserved names that would reintroduce a default/fallback route. */
const RESERVED_TASK_CLASSES = new Set(["default", "fallback", "any", "unknown"]);

const MANIFEST_KEYS = new Set([
  "schemaVersion",
  "experiment",
  "policyRevision",
  "routingMode",
  "fallback",
  "lanes",
  "limitations",
]);
const LANE_KEYS = new Set(["taskClass", "providerID", "modelID", "note"]);

/** Canonical JSON with sorted keys — the shared digest basis for this experiment. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value as Record<string, unknown>)
        .sort()
        .map((key) => [key, canonicalize((value as Record<string, unknown>)[key])]),
    );
  }
  return value;
}

export function canonicalDigest(value: unknown): string {
  return "sha256:" + createHash("sha256").update(canonicalJson(value)).digest("hex");
}

export function routeIdOf(
  route: { providerID: string; modelID: string } | RoutingLane,
): string {
  return `${route.providerID}/${route.modelID}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function needString(value: unknown, what: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", `${what} must be a non-empty string`);
  }
  return value;
}

/**
 * Validate and freeze a routing manifest. Unknown fields are rejected: an
 * unrecognized field (for example anything model-resolving) must not sit in a
 * manifest that claims `routingMode: "explicit-pre-request"`.
 */
export function loadRoutingManifest(raw: unknown): RoutingManifest {
  if (!isRecord(raw)) {
    throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", "manifest must be an object");
  }
  for (const key of Object.keys(raw)) {
    if (!MANIFEST_KEYS.has(key)) {
      throw new ExperimentCRoutingError("E_MANIFEST_UNKNOWN_FIELD", key);
    }
  }
  if (raw.schemaVersion !== ROUTING_MANIFEST_SCHEMA) {
    throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", "schemaVersion");
  }
  if (raw.experiment !== "C") {
    throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", 'experiment must be "C"');
  }
  if (raw.routingMode !== ROUTING_MODE) {
    // Anything other than an explicit pre-request choice (model.resolve,
    // model.transform, host-default, ...) is out of scope for C by design.
    throw new ExperimentCRoutingError("E_MANIFEST_ROUTING_MODE", String(raw.routingMode));
  }
  if (raw.fallback !== NO_FALLBACK) {
    throw new ExperimentCRoutingError("E_MANIFEST_FALLBACK", String(raw.fallback));
  }
  const policyRevision = needString(raw.policyRevision, "policyRevision");
  if (!Array.isArray(raw.lanes) || raw.lanes.length === 0) {
    throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", "lanes must be a non-empty array");
  }
  const seen = new Set<string>();
  const lanes: RoutingLane[] = raw.lanes.map((entry, index) => {
    if (!isRecord(entry)) {
      throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", `lanes[${index}]`);
    }
    for (const key of Object.keys(entry)) {
      if (!LANE_KEYS.has(key)) {
        throw new ExperimentCRoutingError("E_MANIFEST_UNKNOWN_FIELD", `lanes[${index}].${key}`);
      }
    }
    const taskClass = needString(entry.taskClass, `lanes[${index}].taskClass`);
    if (!TASK_CLASS_RE.test(taskClass)) {
      throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", `lanes[${index}].taskClass`);
    }
    if (RESERVED_TASK_CLASSES.has(taskClass)) {
      throw new ExperimentCRoutingError("E_MANIFEST_RESERVED_TASK_CLASS", taskClass);
    }
    if (seen.has(taskClass)) {
      throw new ExperimentCRoutingError("E_MANIFEST_DUPLICATE_TASK_CLASS", taskClass);
    }
    seen.add(taskClass);
    const providerID = needString(entry.providerID, `lanes[${index}].providerID`);
    if (!PROVIDER_RE.test(providerID)) {
      throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", `lanes[${index}].providerID`);
    }
    const modelID = needString(entry.modelID, `lanes[${index}].modelID`);
    // A combined reference here would push provider selection back into the
    // host resolver — exactly what C must not depend on.
    if (!MODEL_ID_RE.test(modelID) || modelID.includes("/")) {
      throw new ExperimentCRoutingError("E_MANIFEST_COMBINED_MODEL_REF", `lanes[${index}].modelID`);
    }
    const lane: RoutingLane =
      entry.note === undefined
        ? Object.freeze({ taskClass, providerID, modelID })
        : Object.freeze({
            taskClass,
            providerID,
            modelID,
            note: needString(entry.note, `lanes[${index}].note`),
          });
    return lane;
  });
  // `limitations` must be an actual array of non-empty strings: silently
  // coercing a non-array (e.g. a bare string) to [] would let a manifest with a
  // malformed disclosure list pass a later length check.
  const limitations: readonly string[] = (() => {
    if (raw.limitations === undefined) return Object.freeze([]);
    if (!Array.isArray(raw.limitations)) {
      throw new ExperimentCRoutingError("E_MANIFEST_SHAPE", "limitations must be an array");
    }
    return Object.freeze(raw.limitations.map((entry, index) => needString(entry, `limitations[${index}]`)));
  })();
  return Object.freeze({
    schemaVersion: ROUTING_MANIFEST_SCHEMA,
    experiment: "C" as const,
    policyRevision,
    routingMode: ROUTING_MODE,
    fallback: NO_FALLBACK,
    lanes: Object.freeze(lanes),
    limitations,
  });
}

/**
 * The routing decision itself: an exact, total-in-one-direction lookup made
 * BEFORE any request. Same manifest + same task class always yields the same
 * frozen route; an unknown class raises instead of degrading.
 */
export function routeRequest(manifest: RoutingManifest, taskClass: string): RoutedModel {
  const lane = manifest.lanes.find((entry) => entry.taskClass === taskClass);
  if (!lane) {
    throw new ExperimentCRoutingError(
      "E_ROUTE_UNKNOWN_TASK_CLASS",
      `no lane for task class "${taskClass}"`,
    );
  }
  return Object.freeze({
    taskClass: lane.taskClass,
    providerID: lane.providerID,
    modelID: lane.modelID,
    policyRevision: manifest.policyRevision,
  });
}

export interface RoutingPolicy {
  select(taskClass: string): RoutedModel;
}

export type RoutingPolicySelection =
  | { kind: "task-class" }
  | { kind: "fixed"; targetTaskClass: string };

/** Select an implementation at the caller's configuration boundary, before dispatch. */
export function createRoutingPolicy(manifest: RoutingManifest, selection: RoutingPolicySelection): RoutingPolicy {
  if (selection.kind === "task-class") return { select: (taskClass) => routeRequest(manifest, taskClass) };
  const { providerID, modelID } = routeRequest(manifest, selection.targetTaskClass);
  return {
    select(taskClass) {
      const declared = routeRequest(manifest, taskClass); // fixed selection does not authorize unknown classes
      return Object.freeze({ ...declared, providerID, modelID });
    },
  };
}

/**
 * Availability observability against an observed inventory (id set). This is a
 * routing-layer check only; it never grants or weakens kernel authority. A
 * failure means: do not dispatch, do not substitute.
 */
export function assertRoutable(route: RoutedModel, inventory: ReadonlySet<string>): void {
  const id = routeIdOf(route);
  if (!inventory.has(id)) {
    throw new ExperimentCRoutingError(
      "E_ROUTE_MODEL_UNAVAILABLE",
      `${id} is not in the observed model inventory (size ${inventory.size})`,
    );
  }
}

/**
 * Provenance tags this experiment accepts as a host-side record. The fixture
 * tag and the tags the pinned live host exposes are kept separate on purpose:
 * `fixture-host-record` is NEVER evidence for a live lane.
 */
export const TRUSTED_METADATA_SOURCES: readonly MetadataSource[] = Object.freeze([
  "fixture-host-record",
  "host-message-metadata",
  "host-context-api",
]);

/** The subset a LIVE lane may trust: what the pinned host actually exposes. */
export const LIVE_TRUSTED_METADATA_SOURCES: readonly MetadataSource[] = Object.freeze([
  "host-message-metadata",
  "host-context-api",
]);

export interface MetadataComparisonOptions {
  /** Tags treated as host-side records at all. Defaults to {@link TRUSTED_METADATA_SOURCES}. */
  readonly trustedSources?: readonly MetadataSource[];
  /**
   * Whether the caller is judging a LIVE lane (default true). When true the
   * source must additionally be one the pinned live host exposes (see
   * {@link LIVE_TRUSTED_METADATA_SOURCES}), so a fixture-only record can never
   * satisfy a live lane. A caller that has not said which mode it is in gets
   * the stricter answer.
   */
  readonly trustedToLiveHost?: boolean;
}

export interface MetadataComparison {
  readonly match: boolean;
  readonly reason:
    | "matched"
    | "effective-metadata-absent"
    | "effective-metadata-mismatch"
    | "metadata-source-untrusted";
  readonly source: MetadataSource | null;
  readonly expected: string;
  readonly observed: string | null;
}

/**
 * Compare route input against the host-recorded effective metadata. Absent
 * metadata, a mismatch, or metadata whose provenance is not on the caller's
 * trusted-record allowlist all resolve to `match: false` — the caller must
 * treat those as failure, never as pass.
 *
 * Provenance is checked against explicit allowlists (see
 * {@link MetadataComparisonOptions}), so trust never rests on a mutable
 * free-text label alone: an echo of the route input is untrusted by name, and
 * a fixture-only record cannot satisfy a live lane.
 */
export function compareEffectiveMetadata(
  route: RoutedModel,
  metadata: EffectiveModelMetadata | null | undefined,
  options: MetadataComparisonOptions = {},
): MetadataComparison {
  const expected = routeIdOf(route);
  if (!metadata || !metadata.providerID || !metadata.modelID || !metadata.source) {
    return {
      match: false,
      reason: "effective-metadata-absent",
      source: null,
      expected,
      observed: null,
    };
  }
  const trustedSources = options.trustedSources ?? TRUSTED_METADATA_SOURCES;
  const trustedToLiveHost = options.trustedToLiveHost ?? true;
  const observed = `${metadata.providerID}/${metadata.modelID}`;
  // A provenance tag outside the declared allowlist is not evidence, even when
  // its values match. This rejects the "route-input-echo" tag by name, and in a
  // live judgement it also rejects fixture-only records.
  if (
    !trustedSources.includes(metadata.source) ||
    (trustedToLiveHost && !LIVE_TRUSTED_METADATA_SOURCES.includes(metadata.source))
  ) {
    return {
      match: false,
      reason: "metadata-source-untrusted",
      source: metadata.source,
      expected,
      observed,
    };
  }
  if (metadata.providerID !== route.providerID || metadata.modelID !== route.modelID) {
    return {
      match: false,
      reason: "effective-metadata-mismatch",
      source: metadata.source,
      expected,
      observed,
    };
  }
  return {
    match: true,
    reason: "matched",
    source: metadata.source,
    expected,
    observed,
  };
}
