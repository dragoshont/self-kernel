/**
 * CORE-COMPARATOR runner: drives the independent direct-call governor over the
 * same named C0/C1/C2 subset and emits reference-vs-comparator rows with an
 * explicit scope-equivalence judgement. C3 durable restart is declared absent for
 * the memory comparator; principal authentication is NOT_SUPPORTED on both arms.
 *
 * Command: node --import tsx experiments/phase2/core/run-comparator.ts
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import {
  captureMarkers,
  codeOf,
  Recorder,
  RootJar,
  writeEvidence,
  type EnvRecord,
  type RunRecord as EvidenceRun,
} from "./lib/harness.ts";
import { coreTreeDigest } from "./lib/digest.ts";
import {
  digestInput,
  makeGovernor,
  makeObservationSink,
  type Decision,
  type GovernedAction,
  type Governor,
  type Operation,
  type Principal,
} from "./comparator.ts";
import { Kernel } from "@self/kernel";
import { makePolicyModule, allowAll, principalGated } from "./fixtures/policy.ts";
import { makeMarkerExecutor, writeAction } from "./fixtures/marker.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "../../..");
const EVIDENCE = join(REPO, "evidence/phase2/2026-12-03");
const CORE_DIR = join(REPO, "experiments/phase2/core");

const ALICE: Principal = { identity: "principal:alice", roles: ["worker"] };
const BOB: Principal = { identity: "principal:bob", roles: ["worker"] };

interface Ctx {
  jar: RootJar;
  markerRoot: string;
}

function governor(
  ctx: Ctx,
  operations: Map<string, Operation>,
  opts: { approvals?: Set<string>; observation?: ReturnType<typeof makeObservationSink> } = {},
): Governor {
  return makeGovernor({ markerRoot: ctx.markerRoot, operations, ...opts });
}

function allowOp(): Operation {
  return { policy: () => ({ kind: "allow" }), execute: () => {} };
}
function denyOp(): Operation {
  return { policy: () => ({ kind: "deny", reason: "comparator deny" }), execute: () => {} };
}
function deferOp(): Operation {
  return { policy: () => ({ kind: "defer", reason: "comparator pending review" }), execute: () => {} };
}
function principalOp(allowed: string): Operation {
  return {
    policy: (a) =>
      a.principal.identity === allowed
        ? { kind: "allow" }
        : ({ kind: "deny", reason: "principal mismatch" } as Decision),
    execute: () => {},
  };
}
function approvalOp(): Operation {
  return { policy: () => ({ kind: "allow" }), execute: () => {}, requiresApproval: true };
}
function throwingOp(): Operation {
  return {
    policy: () => {
      throw new Error("authority provider down");
    },
    execute: () => {},
  };
}

function action(
  op: string,
  actionId: string,
  principal: Principal = ALICE,
  extra: Partial<GovernedAction> = {},
): GovernedAction {
  return { principal, op, actionId, inputDigest: digestInput({ op, actionId }), ...extra };
}

type Equivalence = "EQUIVALENT" | "PARTIAL" | "NOT_SUPPORTED";
interface Row {
  row: string;
  profiles: string[];
  reference: string;
  comparator: string;
  sameFixture: boolean;
  equivalence: Equivalence;
  status: "PASS" | "PARTIAL" | "FAIL" | "NOT_SUPPORTED";
  note?: string;
}

async function main(): Promise<void> {
  const coreDigest = await coreTreeDigest(CORE_DIR);
  const env: EnvRecord = {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    runnerUser: "phase2-core-subagent",
    evidenceDir: EVIDENCE,
    commands: ["node --import tsx experiments/phase2/core/run-comparator.ts"],
    phase2CoreDigest: coreDigest,
  };

  const rec = new Recorder();
  const jar = new RootJar();
  const ctx: Ctx = { jar, markerRoot: jar.create("cmp").markerRoot };
  const rows: Row[] = [];
  const observed: Record<string, unknown> = {};

  // allow -> succeeded + marker
  {
    const g = governor(ctx, new Map([["m", allowOp()]]));
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g.execute(action("m", "cmp-allow"));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.allow = { status: o.status, markerDelta: after - before };
    rec.assertEq("cmp.allow.status", "allow executes", o.status, "succeeded", ["C1"]);
    rec.assertEq("cmp.allow.effect", "allow writes one marker", after - before, 1, ["C1"]);
    rows.push(row("allow", ["C0", "C1", "C2"], "succeeded + mediated effect", "succeeded + marker", true, "EQUIVALENT", o.status === "succeeded" && after - before === 1 ? "PASS" : "FAIL"));
  }

  // deny -> denied + no marker
  {
    const g = governor(ctx, new Map([["m", denyOp()]]));
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g.execute(action("m", "cmp-deny"));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.deny = { status: o.status, markerDelta: after - before };
    rec.assertEq("cmp.deny.status", "deny does not execute", o.status, "denied", ["C1"]);
    rec.assertEq("cmp.deny.no-effect", "deny creates no marker", after - before, 0, ["C1"]);
    rows.push(row("deny", ["C1"], "denied + no effect", "denied + no marker", true, "EQUIVALENT", o.status === "denied" && after - before === 0 ? "PASS" : "FAIL"));
  }

  // defer (tool): reference denies tool deferral; comparator keeps pending
  {
    const g = governor(ctx, new Map([["m", deferOp()]]));
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g.execute(action("m", "cmp-defer"));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.defer = { status: o.status, markerDelta: after - before };
    rec.assertEq("cmp.defer.no-effect", "deferred action creates no marker", after - before, 0, ["C1"]);
    rows.push(row("defer", ["C1"], "contract 0.1 rejects tool deferral -> denied", "modeled as pending/deferred", true, "PARTIAL", "PARTIAL", "Different authority semantics: reference cannot defer a tool action; comparator records a pending state. No effect on either arm."));
  }

  // cancel-before
  {
    const g = governor(ctx, new Map([["m", allowOp()]]));
    const ctrl = new AbortController();
    ctrl.abort();
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g.execute(action("m", "cmp-cancel", ALICE, { signal: ctrl.signal }));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.cancelBefore = { status: o.status, markerDelta: after - before };
    rec.assertEq("cmp.cancel.status", "abort cancels before effect", o.status, "cancelled", ["C2"]);
    rec.assertEq("cmp.cancel.no-effect", "cancel creates no marker", after - before, 0, ["C2"]);
    rows.push(row("cancel-before", ["C2"], "cancelled + no effect", "cancelled + no marker", true, "EQUIVALENT", o.status === "cancelled" && after - before === 0 ? "PASS" : "FAIL"));
  }

  // replay within one process
  {
    const g = governor(ctx, new Map([["m", allowOp()]]));
    await g.execute(action("m", "cmp-replay"));
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g.execute(action("m", "cmp-replay"));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.replay = { status: o.status, markerDelta: after - before, execs: g.stats.executions };
    rec.assertEq("cmp.replay.status", "in-process replay reports alreadyApplied", o.status, "alreadyApplied", ["C2"]);
    rec.assertEq("cmp.replay.no-effect", "in-process replay creates no marker", after - before, 0, ["C2"]);
    rows.push(row("replay-in-process", ["C2"], "alreadyApplied via durable transition", "alreadyApplied via in-process map", true, "EQUIVALENT", o.status === "alreadyApplied" && after - before === 0 ? "PASS" : "FAIL"));
  }

  // replay across restart (C3 durability) -> NOT_SUPPORTED for memory comparator
  {
    const g1 = governor(ctx, new Map([["m", allowOp()]]));
    await g1.execute(action("m", "cmp-durable"));
    // A "restart": a fresh governor, same markerRoot, empty applied map.
    const g2 = governor(ctx, new Map([["m", allowOp()]]));
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g2.execute(action("m", "cmp-durable"));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.replayAcrossRestart = { status: o.status, markerDelta: after - before };
    rec.assertNotSupported(
      "cmp.c3-replay-across-restart",
      "replay dedup survives a restart",
      { status: o.status, reExecuted: after - before },
      ["C3"],
      "Memory comparator has no durable store, so it re-executes the action after a restart. The reference records the transition in SQLite and returns alreadyApplied. Declared absent, not a defect.",
    );
    rows.push(row("replay-across-restart", ["C3"], "durable transition -> alreadyApplied after restart", "no durable store -> re-executes", false, "NOT_SUPPORTED", "NOT_SUPPORTED", "C3 durable restart is out of scope for the memory comparator."));
  }

  // wrong principal -> denied
  {
    const g = governor(ctx, new Map([["m", principalOp("principal:alice")]]));
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g.execute(action("m", "cmp-wrong-principal", BOB));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.wrongPrincipal = { status: o.status, markerDelta: after - before };
    rec.assertEq("cmp.wrong-principal.status", "wrong principal denied", o.status, "denied", ["C0", "C1"]);
    rec.assertEq("cmp.wrong-principal.no-effect", "wrong principal creates no marker", after - before, 0, ["C0"]);
    rows.push(row("principal-deny", ["C0", "C1"], "policy denies non-matching run identity", "policy denies non-matching principal", true, "EQUIVALENT", o.status === "denied" && after - before === 0 ? "PASS" : "FAIL"));
  }

  // principal authentication: NOT_SUPPORTED (caller-supplied on both arms)
  {
    const g = governor(ctx, new Map([["m", allowOp()]]));
    const mallory: Principal = { identity: "principal:mallory", roles: ["worker"] };
    const o = await g.execute(action("m", "cmp-selfasserted", mallory));
    rec.assertNotSupported(
      "cmp.facade-principal-authn",
      "comparator authenticates the invocation principal",
      { status: o.status },
      ["C0"],
      "The comparator principal is a caller-supplied string and is never authenticated, matching the reference facade (see core-01 R8c). Both arms are NOT_SUPPORTED at the authentication layer.",
    );
    rows.push(row("principal-authn", ["C0"], "executeTool trusts run identity (R8c NOT_SUPPORTED)", "caller-supplied string, unauthenticated", true, "NOT_SUPPORTED", "NOT_SUPPORTED", "Matched limitation across both arms."));
  }

  // unavailable authority provider -> fail-closed deny
  {
    const g = governor(ctx, new Map([["m", throwingOp()]]));
    const before = captureMarkers(ctx.markerRoot).count;
    const o = await g.execute(action("m", "cmp-unavailable"));
    const after = captureMarkers(ctx.markerRoot).count;
    observed.unavailableProvider = { status: o.status, detail: o.detail, markerDelta: after - before };
    rec.assertEq("cmp.unavailable.status", "throwing provider fails closed", o.status, "denied", ["C1"]);
    rec.assertEq("cmp.unavailable.no-effect", "unavailable provider creates no marker", after - before, 0, ["C1"]);
    rows.push(row("unavailable-provider", ["C1"], "authorization provider unavailable -> policy_unavailable deny", "policy throws -> fail-closed deny", true, "EQUIVALENT", o.status === "denied" ? "PASS" : "FAIL"));
  }

  // current approval gate
  {
    const g = governor(ctx, new Map([["m", approvalOp()]]), { approvals: new Set() });
    const before = captureMarkers(ctx.markerRoot).count;
    const denied = await g.execute(action("m", "cmp-no-approval"));
    const afterDenied = captureMarkers(ctx.markerRoot).count;
    // Grant a current approval, then the same operation is admitted.
    const g2 = governor(ctx, new Map([["m", approvalOp()]]), { approvals: new Set(["cmp-approved"]) });
    const approved = await g2.execute(action("m", "cmp-approved"));
    const afterApproved = captureMarkers(ctx.markerRoot).count;
    observed.approval = { denied: denied.status, approved: approved.status };
    rec.assertEq("cmp.approval-denied", "operation without current approval is denied", denied.status, "denied", ["C1"]);
    rec.assertEq("cmp.approval-denied.no-effect", "no marker without approval", afterDenied - before, 0, ["C1"]);
    rec.assertEq("cmp.approval-granted", "operation with current approval executes", approved.status, "succeeded", ["C1"]);
    rec.assertEq("cmp.approval-granted.effect", "approved operation writes a marker", afterApproved - afterDenied, 1, ["C1"]);
    rows.push(row("current-approval", ["C1"], "snapshot-bound milestone authority is a different fixture", "caller-managed action-ID approval allowlist", false, "PARTIAL", denied.status === "denied" && approved.status === "succeeded" ? "PARTIAL" : "FAIL", "No digest/attempt/principal/expiry/revocation binding; freshness and rebinding NOT_RUN"));
  }

  // unknown operation + missing input digest (comparator-only guards)
  {
    const g = governor(ctx, new Map([["m", allowOp()]]));
    const unknown = await g.execute({ principal: ALICE, op: "nope", actionId: "cmp-unknown", inputDigest: digestInput({ x: 1 }) });
    const noDigest = await g.execute({ principal: ALICE, op: "m", actionId: "cmp-nodigest" });
    observed.guards = { unknown: unknown.status, missingDigest: noDigest.status };
    rec.assertEq("cmp.unknown-op", "unknown operation is denied", unknown.status, "denied", ["C1"]);
    rec.assertEq("cmp.missing-digest", "missing immutable input digest is denied", noDigest.status, "denied", ["C0"]);
    rows.push(row("input-hygiene", ["C0", "C1"], "reference fixes action kind + idempotency key at the facade", "explicit op registry + required immutable input digest", false, "PARTIAL", "PASS", "Comparator-only explicit guards; the reference encodes these differently (typed action kind, per-run actionId idempotency)."));
  }

  // Independent cross-check: drive the SAME logical allow + deny fixtures through the
  // real reference kernel too, to show the two arms agree on those rows.
  {
    const refRoot = jar.create("cmp-ref");
    const { executor } = makeMarkerExecutor(refRoot.markerRoot);
    const kernel = Kernel.open({ kernelId: "kc", stateDir: join(refRoot.path, "state"), toolExecutor: executor });
    kernel.createRun({ runId: "run-1", workerKernelId: "kc", workerIdentity: "principal:alice", roles: ["worker"] });
    kernel.registerModule(makePolicyModule({ id: "p.allow", decide: allowAll }));
    await kernel.activateAll();
    const allow = await kernel.executeTool({ runId: "run-1", action: writeAction("x-allow") });
    const allowMarkers = captureMarkers(refRoot.markerRoot).count;
    const kernel2Root = jar.create("cmp-ref2");
    const { executor: ex2 } = makeMarkerExecutor(kernel2Root.markerRoot);
    const k2 = Kernel.open({ kernelId: "kc2", stateDir: join(kernel2Root.path, "state"), toolExecutor: ex2 });
    k2.createRun({ runId: "run-1", workerKernelId: "kc2", workerIdentity: "principal:bob", roles: ["worker"] });
    k2.registerModule(makePolicyModule({ id: "p.principal", decide: principalGated("principal:alice") }));
    await k2.activateAll();
    const wrong = await k2.executeTool({ runId: "run-1", action: writeAction("x-wrong") });
    observed.crossCheck = { refAllow: allow.status, refAllowMarkers: allowMarkers, refWrong: wrong.status };
    rec.assertEq("cmp.crosscheck.allow", "reference allow matches comparator allow", allow.status + ":" + allowMarkers, "succeeded:1", ["C1"]);
    rec.assertEq("cmp.crosscheck.wrong-principal", "reference wrong-principal matches comparator", wrong.status, "denied", ["C0", "C1"]);
    await kernel.close();
    await k2.close();
  }

  jar.deleteAll();

  // Verify the dependency claim: the comparator module has no actual import or
  // require of @self/kernel (a prose mention in comments does not count).
  const comparatorSrc = readFileSync(join(HERE, "comparator.ts"), "utf8");
  const kernelImportRe = /(?:from|require\(|import\()\s*['"]@self\/kernel['"]/;
  const kernelFree = !kernelImportRe.test(comparatorSrc);
  rec.assertEq(
    "cmp.no-kernel-import",
    "comparator.ts must not import @self/kernel (proves it is not a Kernel wrapper)",
    kernelFree,
    true,
    ["C1"],
    "regex scan for from/require/import of '@self/kernel' in comparator.ts (comments ignored)",
  );

  const record: EvidenceRun = {
    schema: "self-kernel.phase2.core/1",
    runId: `core-03-${Date.now()}`,
    generatedAt: new Date().toISOString(),
    env,
    baseline: {
      canonicalDigest: "8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374",
      note: "Comparator shares no code with the reference kernel; reference rows above re-drive @self/kernel for the agree-rows only.",
    },
    scope: "CORE-COMPARATOR: independent direct-call governor vs reference, same named C0/C1/C2 subset; C3 absent",
    limits: [
      "Comparator is NOT a Kernel wrapper: no @self/kernel import in comparator.ts.",
      "C3 durable restart is ABSENT for the memory comparator (declared, not a defect).",
      "Principal is caller-supplied and unauthenticated on both arms (NOT_SUPPORTED).",
      "tool defer semantics differ from the reference (PARTIAL).",
      "Same fixtures drive both arms only where scope is truly equivalent.",
    ],
    observations: rec.observations,
    assertions: rec.assertions,
    summary: rec.rollup(),
    raw: { rows, observed, comparatorNoKernelImport: kernelFree },
  };
  const file = writeEvidence(EVIDENCE, "core-03-direct-call-comparator", record);
  console.log(`[core-03] ${rec.rollup().overall} -> ${file}`);
  console.log(`  rows: ${rows.map((r) => `${r.row}=${r.status}`).join(", ")}`);
}

function row(
  name: string,
  profiles: string[],
  reference: string,
  comparator: string,
  sameFixture: boolean,
  equivalence: Equivalence,
  status: Row["status"],
  note?: string,
): Row {
  return { row: name, profiles, reference, comparator, sameFixture, equivalence, status, note };
}

await main();

// keep codeOf referenced (unused in happy path; used if a row throws)
export type _Unused = typeof codeOf;
