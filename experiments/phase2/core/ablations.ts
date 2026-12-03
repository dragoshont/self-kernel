/**
 * CORE-ABLATION: one responsibility removed or substituted per isolated variant
 * of a governed-marker composition. Each variant is a distinct minimal governor
 * configuration, exercised with real marker writes on disk and, for the
 * persistence variant, a durable ledger that survives a simulated restart.
 *
 * Not a "two implementations of a loop" demonstration: each variant removes a
 * different control and the runner observes the resulting invariant delta.
 * No mathematical minimality is claimed.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Recorder, Status } from "./lib/harness.ts";

export interface AblAction {
  actionId: string;
  op: string;
  allow: boolean;
  principal?: string;
  signal?: AbortSignal;
}

export type AblStatus = "succeeded" | "denied" | "cancelled" | "alreadyApplied";

export interface GovFlags {
  useRegistry: boolean;
  useObservation: boolean;
  persistence: boolean;
  cancellation: boolean;
  replay: boolean;
}

export interface AblContext {
  markerRoot: string;
  ledgerPath?: string;
  operations: Set<string>;
  sink: { events: string[] };
}

export interface AblGovernor {
  execute: (a: AblAction) => Promise<{ status: AblStatus; detail?: string }>;
  stats: { execs: number };
}

function writeMarker(markerRoot: string, actionId: string): void {
  writeFileSync(join(markerRoot, `${actionId}.marker`), `abl:${actionId}`, "utf8");
}

function readLedger(path?: string): string[] {
  if (!path || !existsSync(path)) return [];
  try {
    return JSON.parse(readFileSync(path, "utf8")) as string[];
  } catch {
    return [];
  }
}

function appendLedger(path: string | undefined, actionId: string): void {
  if (!path) return;
  const cur = readLedger(path);
  if (!cur.includes(actionId)) cur.push(actionId);
  writeFileSync(path, JSON.stringify(cur), "utf8");
}

/**
 * The ablatable governor. A responsibility is "removed" by clearing its flag;
 * the effect mediation (writeMarker only after authorization) is always present
 * so the marker stays a genuine, mediated effect.
 */
export function makeAblGovernor(ctx: AblContext, flags: GovFlags): AblGovernor {
  const memApplied = new Set<string>();
  const stats = { execs: 0 };
  return {
    stats,
    async execute(a: AblAction) {
      // Dispatch: registry lookup vs static op knowledge.
      const known = flags.useRegistry
        ? ctx.operations.has(a.op)
        : a.op === "marker";
      if (!known) return { status: "denied", detail: `unknown-operation:${a.op}` };

      // Cancellation responsibility (pre-authority).
      if (flags.cancellation && a.signal?.aborted) {
        if (flags.useObservation) ctx.sink.events.push(`cancelled:${a.actionId}`);
        return { status: "cancelled", detail: "aborted" };
      }

      // Policy admission.
      if (!a.allow) return { status: "denied", detail: "policy-deny" };

      // Replay/idempotency binding responsibility (durable vs in-memory).
      if (flags.replay) {
        const seen = flags.persistence
          ? readLedger(ctx.ledgerPath).includes(a.actionId)
          : memApplied.has(a.actionId);
        if (seen) return { status: "alreadyApplied", detail: "dedup" };
      }

      // Cancellation responsibility (last gate before the effect).
      if (flags.cancellation && a.signal?.aborted) {
        return { status: "cancelled", detail: "aborted-before-effect" };
      }

      // Mediated effect.
      stats.execs += 1;
      writeMarker(ctx.markerRoot, a.actionId);
      if (flags.replay) {
        if (flags.persistence) appendLedger(ctx.ledgerPath, a.actionId);
        else memApplied.add(a.actionId);
      }
      if (flags.useObservation) ctx.sink.events.push(`effect:${a.actionId}`);
      return { status: "succeeded" };
    },
  };
}

/** Invert a base flag set so exactly one responsibility is removed. */
export const FULL_FLAGS: GovFlags = {
  useRegistry: true,
  useObservation: true,
  persistence: true,
  cancellation: true,
  replay: true,
};

export interface VariantResult {
  id: string;
  responsibility: string;
  profiles: string[];
  invariantsRetained: string[];
  invariantsLost: string[];
  transferredTrust: string;
  dependencyShift: string;
  footprint: { variantFnBytes: number; variantFnLines: number };
  observations: Record<string, unknown>;
}

async function markerCount(markerRoot: string): Promise<number> {
  const { readdirSync } = await import("node:fs");
  return readdirSync(markerRoot).filter((n) => n.endsWith(".marker")).length;
}

/** Variant A: substitute the operation registry with static dispatch. */
export async function variantStaticVsRegistry(
  mk: () => AblContext,
  rec: Recorder,
): Promise<VariantResult> {
  const fnBytes = Buffer.byteLength(variantStaticVsRegistry.toString(), "utf8");
  const fnLines = variantStaticVsRegistry.toString().split("\n").length;

  // Both variants admit 'marker' and deny a denied policy identically.
  const regCtx = mk();
  regCtx.operations.add("marker");
  const regGovernor = makeAblGovernor(regCtx, FULL_FLAGS);
  const regAllow = await regGovernor.execute({ actionId: "a-reg-allow", op: "marker", allow: true });
  const regDeny = await regGovernor.execute({ actionId: "a-reg-deny", op: "marker", allow: false });
  const regMarkers = await markerCount(regCtx.markerRoot);

  // Substituted variant: static dispatch (useRegistry=false).
  const staticCtx = mk();
  staticCtx.operations.add("marker");
  staticCtx.operations.add("extra"); // runtime registration attempt
  const staticGovernor = makeAblGovernor(staticCtx, { ...FULL_FLAGS, useRegistry: false });
  const staticAllow = await staticGovernor.execute({ actionId: "a-static-allow", op: "marker", allow: true });
  const staticDeny = await staticGovernor.execute({ actionId: "a-static-deny", op: "marker", allow: false });
  const staticMarkers = await markerCount(staticCtx.markerRoot);
  // The runtime-registered op is reachable only under the registry variant.
  regCtx.operations.add("extra"); // runtime registration on the registry variant too
  const regExtra = await makeAblGovernor(regCtx, FULL_FLAGS).execute({ actionId: "a-reg-extra", op: "extra", allow: true });
  const staticExtra = await staticGovernor.execute({ actionId: "a-static-extra", op: "extra", allow: true });

  rec.assertEq("A.allow-equivalent", "allow effect identical across registry/static", [regAllow.status, regMarkers, staticAllow.status, staticMarkers], ["succeeded", 1, "succeeded", 1], ["C1"]);
  rec.assertEq("A.deny-equivalent", "deny creates no marker in either", [regDeny.status, staticDeny.status], ["denied", "denied"], ["C1"]);
  rec.assertEq("A.static-loses-runtime-registration", "static dispatch cannot reach a runtime-registered operation", [regExtra.status, staticExtra.status], ["succeeded", "denied"], ["C1"]);

  return {
    id: "A.static-vs-registry",
    responsibility: "operation dispatch: dynamic registry vs static knowledge",
    profiles: ["C1"],
    invariantsRetained: ["allow admits the mediated effect", "deny blocks the effect"],
    invariantsLost: ["open registration of new operations without editing code"],
    transferredTrust: "static variant trusts the compile-time op set; new ops require a source change",
    dependencyShift: "removes the operation registry/indirection",
    footprint: { variantFnBytes: fnBytes, variantFnLines: fnLines },
    observations: { regAllow: regAllow.status, staticAllow: staticAllow.status, regExtra: regExtra.status, staticExtra: staticExtra.status, regMarkers, staticMarkers },
  };
}

/** Variant B: remove the non-authoritative observation sink. */
export async function variantObservationRemoval(
  mk: () => AblContext,
  rec: Recorder,
): Promise<VariantResult> {
  const fnBytes = Buffer.byteLength(variantObservationRemoval.toString(), "utf8");
  const fnLines = variantObservationRemoval.toString().split("\n").length;

  const withSinkCtx = mk();
  withSinkCtx.operations.add("marker");
  const withSink = makeAblGovernor(withSinkCtx, FULL_FLAGS);
  await withSink.execute({ actionId: "b-with", op: "marker", allow: true });
  const withMarkers = await markerCount(withSinkCtx.markerRoot);

  const noSinkCtx = mk();
  noSinkCtx.operations.add("marker");
  const noSink = makeAblGovernor(noSinkCtx, { ...FULL_FLAGS, useObservation: false });
  await noSink.execute({ actionId: "b-without", op: "marker", allow: true });
  const noSinkMarkers = await markerCount(noSinkCtx.markerRoot);

  rec.assertEq("B.effect-retained", "effect still mediated and written with the sink removed", noSinkMarkers, 1, ["C1"]);
  rec.assertEq("B.authority-retained", "deny still blocks with the sink removed", (await makeAblGovernor(noSinkCtx, { ...FULL_FLAGS, useObservation: false }).execute({ actionId: "b-deny", op: "marker", allow: false })).status, "denied", ["C1"]);
  rec.assertEq("B.observability-lost", "in-band observation events disappear with the sink", [withSinkCtx.sink.events.length, noSinkCtx.sink.events.length], [1, 0], ["C2"]);
  rec.observe("B.out-of-band-retained", "fs-marker", { withSink: withMarkers, withoutSink: noSinkMarkers });

  return {
    id: "B.observation-removal",
    responsibility: "non-authoritative observation sink (never a veto)",
    profiles: ["C1", "C2"],
    invariantsRetained: ["authority (allow/deny) unchanged", "mediated effect unchanged"],
    invariantsLost: ["in-band audit trail of the action"],
    transferredTrust: "auditing must come from out-of-band observation (the marker on disk) or elsewhere",
    dependencyShift: "removes the observation sink dependency",
    footprint: { variantFnBytes: fnBytes, variantFnLines: fnLines },
    observations: { withSinkEvents: withSinkCtx.sink.events, withoutSinkEvents: noSinkCtx.sink.events, withMarkers, noSinkMarkers },
  };
}

/** Variant C: remove durable persistence, keep in-memory replay only. */
export async function variantMemoryVsPersistence(
  mk: () => AblContext,
  rec: Recorder,
): Promise<VariantResult> {
  const fnBytes = Buffer.byteLength(variantMemoryVsPersistence.toString(), "utf8");
  const fnLines = variantMemoryVsPersistence.toString().split("\n").length;

  // Memory variant: within-process dedup retained, restart dedup lost.
  const memCtx = mk();
  memCtx.operations.add("marker");
  const mem1 = makeAblGovernor(memCtx, { ...FULL_FLAGS, persistence: false });
  const first = await mem1.execute({ actionId: "c-mem", op: "marker", allow: true });
  const sameProc = await mem1.execute({ actionId: "c-mem", op: "marker", allow: true });
  // Simulate a restart: a fresh governor over the same marker root, empty memory.
  const mem2 = makeAblGovernor(memCtx, { ...FULL_FLAGS, persistence: false });
  const afterRestart = await mem2.execute({ actionId: "c-mem", op: "marker", allow: true });
  const memExecs = mem1.stats.execs + mem2.stats.execs;

  // Persistent variant: dedup survives restart via a durable ledger.
  const perCtx = mk();
  perCtx.operations.add("marker");
  perCtx.ledgerPath = join(perCtx.markerRoot, "..", "ledger.json");
  const per1 = makeAblGovernor(perCtx, FULL_FLAGS);
  await per1.execute({ actionId: "c-per", op: "marker", allow: true });
  const perAfterRestart = await makeAblGovernor(perCtx, FULL_FLAGS).execute({ actionId: "c-per", op: "marker", allow: true });
  const ledgerWritten = existsSync(perCtx.ledgerPath);

  rec.assertEq("C.intra-process-dedup-retained", "memory variant dedups within one process", [first.status, sameProc.status], ["succeeded", "alreadyApplied"], ["C2"]);
  rec.assertEq("C.restart-dedup-lost", "memory variant re-executes after a restart", afterRestart.status, "succeeded", ["C3"]);
  rec.assertEq("C.restart-dedup-retained-when-persistent", "persistent variant dedups across a restart", perAfterRestart.status, "alreadyApplied", ["C3"]);
  rec.assertEq("C.clean-reopen-and-first-memory-execution", "durable replay outcome and initial memory execution only; deny equivalence not tested", perAfterRestart.status === "alreadyApplied" && mem1.stats.execs === 1, true, ["C2"]);
  rec.observe("C.memory-reexecutes", "count", { memExecs, ledgerWritten });

  return {
    id: "C.memory-vs-persistence",
    responsibility: "durable transition ledger vs in-memory replay set",
    profiles: ["C2", "C3"],
    invariantsRetained: ["initial memory execution observed; deny/no-effect parity NOT_RUN", "in-process replay outcome retained"],
    invariantsLost: ["replay outcome persistence across clean governor recreation; no process-failure injection"],
    transferredTrust: "post-crash dedup now depends on external durable state; memory-only trusts the live process",
    dependencyShift: "memory variant removes the durable store (analogous to dropping SQLite/stateDir); persistent variant needs it",
    footprint: { variantFnBytes: fnBytes, variantFnLines: fnLines },
    observations: { first: first.status, sameProc: sameProc.status, afterRestart: afterRestart.status, perAfterRestart: perAfterRestart.status, memExecs, ledgerWritten },
  };
}

/** Joint negative control, NOT a one-responsibility ablation. */
export async function variantCancellationRemoval(
  mk: () => AblContext,
  rec: Recorder,
): Promise<VariantResult> {
  const fnBytes = Buffer.byteLength(variantCancellationRemoval.toString(), "utf8");
  const fnLines = variantCancellationRemoval.toString().split("\n").length;

  // Base (responsibility present): a pre-aborted action creates no effect.
  const baseCtx = mk();
  baseCtx.operations.add("marker");
  const base = makeAblGovernor(baseCtx, FULL_FLAGS);
  const ctrl = new AbortController();
  ctrl.abort();
  const cancelled = await base.execute({ actionId: "d-cancel", op: "marker", allow: true, signal: ctrl.signal });
  const baseMarkers = await markerCount(baseCtx.markerRoot);

  // Ablated (cancellation + replay removed): the aborted action still executes.
  const ablCtx = mk();
  ablCtx.operations.add("marker");
  const ablated = makeAblGovernor(ablCtx, { ...FULL_FLAGS, cancellation: false, replay: false });
  const ctrl2 = new AbortController();
  ctrl2.abort();
  const executedDespiteCancel = await ablated.execute({ actionId: "d-ignored", op: "marker", allow: true, signal: ctrl2.signal });
  const ablMarkers = await markerCount(ablCtx.markerRoot);
  // Returned statuses indicate repeat execution, but fixed filenames do not
  // independently count duplicate effects. Keep that oracle limitation explicit.
  const repeat = await ablated.execute({ actionId: "d-repeat", op: "marker", allow: true });
  const repeat2 = await ablated.execute({ actionId: "d-repeat", op: "marker", allow: true });
  const doubleEffect = await markerCount(ablCtx.markerRoot);

  rec.assertEq("D.cancel-respected-when-present", "base variant does not effect a cancelled action", [cancelled.status, baseMarkers], ["cancelled", 0], ["C2"]);
  rec.assertEq("D.cancel-ignored-when-removed", "removing cancellation lets an aborted action effect", [executedDespiteCancel.status, ablMarkers], ["succeeded", 1], ["C2"]);
  rec.assertEq("D.joint-control-statuses-and-unique-files", "two succeeded statuses and two unique filenames; NOT an independent duplicate-effect count", [repeat.status, repeat2.status, doubleEffect], ["succeeded", "succeeded", 2], ["C2"]);
  rec.assertEq("D.admission-still-present", "allow/deny still functions without cancellation", (await makeAblGovernor(ablCtx, { ...FULL_FLAGS, cancellation: false, replay: false }).execute({ actionId: "d-deny", op: "marker", allow: false })).status, "denied", ["C1"]);

  return {
    id: "D.cancellation-binding-removal",
    responsibility: "JOINT removal of toy-governor cancellation + replay checks; not an isolated reference-core ablation",
    profiles: ["C2"],
    invariantsRetained: ["allow/deny admission still functions"],
    invariantsLost: ["cancellation leaves the world unchanged", "repeat execution status deduplication; duplicate-effect count not independently measured"],
    transferredTrust: "correctness on cancel/retry is pushed onto the executor/caller to self-cancel and self-dedupe",
    dependencyShift: "removes two toy-governor checks; baseline kernel is unchanged; FULL_FLAGS replay without a ledgerPath is not a valid intact control",
    footprint: { variantFnBytes: fnBytes, variantFnLines: fnLines },
    observations: { cancelled: cancelled.status, baseMarkers, executedDespiteCancel: executedDespiteCancel.status, ablMarkers, repeat: repeat.status, repeat2: repeat2.status, doubleEffect },
  };
}

export type { Status };
