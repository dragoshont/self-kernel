import assert from "node:assert/strict";
import { appendFile, readFile } from "node:fs/promises";
import { join } from "node:path";
import { Kernel } from "@self/kernel";
import type { ToolActionRequest as ContractAction } from "@self/contracts";
import { sourceDigest } from "../../../scripts/source-digest.ts";
import { fresh, removeOwned, sources, record, root, baselineDigest } from "../common.ts";
import { makePolicyModule } from "../core/fixtures/policy.ts";
import { firstPartyRuntimeFingerprint } from "../applications/runtime-provenance.ts";

const directory = await fresh("strong-oracle");
const files = await sources(["experiments/phase2/audit/ORACLE-CORRECTION.md", "experiments/phase2/audit/strong-oracle.ts",
  "experiments/phase2/core/fixtures/policy.ts", "experiments/phase2/applications/runtime-provenance.ts", "experiments/phase2/common.ts"]);
const runtimeBefore = await firstPartyRuntimeFingerprint();
const outcomes: any[] = [];
try {
  assert.equal(await sourceDigest(root), baselineDigest);
  for (const withObservation of [true, false]) {
    const stateDir = join(directory, withObservation ? "observed" : "no-observer");
    const ledger = join(directory, withObservation ? "observed.jsonl" : "no-observer.jsonl");
    let executorCalls = 0, observedEvents = 0;
    const readLedger = async () => (await readFile(ledger, "utf8").catch(() => "")).trim().split("\n").filter(Boolean).map(s => JSON.parse(s));
    const executor = async (action: ContractAction) => {
      executorCalls++;
      await appendFile(ledger, JSON.stringify({ actionId: action.actionId, value: "harmless-append" }) + "\n", { mode: 0o600 });
      return { actionId: action.actionId, status: "succeeded" as const };
    };
    const open = () => {
      const kernel = Kernel.open({ kernelId: "strong-oracle", stateDir, toolExecutor: executor,
        observations: withObservation ? { emit() { observedEvents++; } } : undefined });
      kernel.registerModule(makePolicyModule({ id: "org.phase2.strong-oracle", decide: input =>
        input.kind === "tool" && input.action?.payload.allow === true ? { kind: "allow" } : { kind: "deny", reason: "fixture-denied" } }));
      kernel.createRun({ runId: "one-run", workerKernelId: "worker", workerIdentity: "trusted-fixture", roles: ["worker"] });
      return kernel;
    };
    let kernel = open();
    const action = (actionId: string, allow: boolean): ContractAction => ({ actionId, kind: "write", payload: { allow } });
    try {
      assert.equal((await kernel.executeTool({ runId: "one-run", action: action("first", true) })).status, "succeeded");
      assert.equal((await readLedger()).length, 1);
      assert.equal((await kernel.executeTool({ runId: "one-run", action: action("denied", false) })).status, "denied");
      const abort = new AbortController(); abort.abort();
      assert.equal((await kernel.executeTool({ runId: "one-run", action: action("cancelled", true), signal: abort.signal })).status, "cancelled");
      assert.equal((await kernel.executeTool({ runId: "one-run", action: action("first", true) })).alreadyApplied, true);
      assert.equal(executorCalls, 1);
      assert.equal((await readLedger()).length, 1);
      await kernel.close();
      kernel = open();
      assert.equal((await kernel.executeTool({ runId: "one-run", action: action("first", true) })).alreadyApplied, true);
      assert.equal(executorCalls, 1);
      assert.equal((await readLedger()).length, 1);
      assert.equal((await kernel.executeTool({ runId: "one-run", action: action("fresh-after-reopen", true) })).status, "succeeded");
      assert.equal(executorCalls, 2);
      const rows = await readLedger();
      assert.equal(rows.length, 2);
      assert.deepEqual(rows.map(row => row.actionId), ["first", "fresh-after-reopen"]);
      if (withObservation) assert(observedEvents > 0);
      else assert.equal(observedEvents, 0);
      outcomes.push({ withObservation, status: "PASS", executorCalls, observedEvents, ledger: rows,
        checks: ["allow-append", "deny-no-append", "cancel-no-append", "duplicate-no-append", "clean-reopen-replay-no-append",
          "same-executor-live-after-reopen", "actual-observer-removed"] });
    } finally { await kernel.close(); }
  }
  assert.deepEqual(outcomes[0].ledger, outcomes[1].ledger);
  const runtimeAfter = await firstPartyRuntimeFingerprint();
  assert.equal(runtimeBefore.digest, runtimeAfter.digest);
  await record("strong-oracle-01.json", { experiment: "phase2-strong-executor-oracle-and-reference-observation-removal", result: "PASS",
    recordedAt: new Date().toISOString(), baselineDigestRecomputed: await sourceDigest(root), files,
    environment: { node: process.version, platform: process.platform, arch: process.arch }, runtimeBefore, runtimeAfter, outcomes,
    modelCalls: 0, limits: ["clean close/reopen only, not process-failure injection", "one append-only local fixture effect",
      "does not retroactively strengthen old fixed-filename counts", "not arbitrary atomic external exactly-once"] });
} finally { await removeOwned(directory); }
