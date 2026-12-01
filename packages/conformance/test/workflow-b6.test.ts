import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { createConnection } from "node:net";
import { chmod, mkdir, mkdtemp, readFile, readdir, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  B6PromptBudget,
  assertSafeB6OutputPath,
  buildBudgetAccounting,
  classifyB6InstalledHostProgression,
  exceptionalStep,
  loadB6Inputs,
  parseB6Args,
  shouldAttemptB6Progression,
  summarizeUsage,
  validateB6CallLedger,
  validateB6EvidenceIntegrity,
} from "../../../scripts/experiment-b6.js";
import {
  B6WorkflowController,
  startB6Gateway,
} from "../../../scripts/experiment-b6-controller.js";
import {
  B6PrivateEvidenceStore,
  readB6RecoveryState,
} from "../../../scripts/experiment-b6-evidence.js";
import {
  baseB6Milestones,
  cumulativeB6SupplementalMilestones,
} from "../../../scripts/experiment-b6-checks.js";
import {
  buildB6PluginLocation,
  stopB6ChildProcess,
  unavailableB6Observation,
  verifyB6PluginBuild,
} from "../../../scripts/experiment-b6-live.js";
import { checkApplication } from "../../../scripts/experiment-b4-check.js";
import {
  B6_ARMS,
  B6_HOST_ALLOW_RULE,
  B6_MODEL,
  B6_PERMISSION_ACTION,
  B6_PLUGIN_ID,
  B6_PROTOCOL,
  B6_REPORT_SCHEMA,
  B6_REQUEST_SCHEMA,
  B6_ROUTE_ID,
  B6_TASK_FIXTURE_DIGEST,
  B6_TOOL_NAME,
  b6HostConfig,
  b6PluginSource,
  b6SessionCreateBody,
  compareB6EffectiveModel,
  digestB6,
  inspectB6Context,
  inspectB6LocationConfig,
  inspectB6Permissions,
  inspectB6RouteInventory,
  parseB6AdvanceReply,
  parseB6AdvanceRequest,
  parseB6Intent,
  parseB6Verdict,
  type B6AdvanceRequest,
} from "../../../scripts/experiment-b6-protocol.js";

const execFileAsync = promisify(execFile);
const root = fileURLToPath(new URL("../../..", import.meta.url));
const cleanup: string[] = [];

afterEach(async () => {
  for (const directory of cleanup.splice(0)) {
    await makeWritable(directory).catch(() => undefined);
    await rm(directory, { recursive: true, force: true });
  }
});

async function makeWritable(directory: string): Promise<void> {
  await chmod(directory, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) await makeWritable(join(directory, entry.name));
  }
}

async function rawGateway(socketPath: string, line: string): Promise<unknown> {
  return await new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    let text = "";
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("B6 test gateway timeout"));
    }, 3_000);
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(line));
    socket.on("data", (chunk: string) => {
      text += chunk;
      const boundary = text.indexOf("\n");
      if (boundary < 0) return;
      clearTimeout(timer);
      try {
        resolve(JSON.parse(text.slice(0, boundary)));
      } catch (error) {
        reject(error);
      } finally {
        socket.destroy();
      }
    });
    socket.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function gatewayRequest(overrides: Partial<B6AdvanceRequest> = {}): B6AdvanceRequest {
  return {
    schemaVersion: B6_REQUEST_SCHEMA,
    requestID: "call_b6_1",
    sessionID: "session_b6_1",
    messageID: "message_b6_1",
    agent: "build",
    protocol: B6_PROTOCOL,
    input: { operation: "advance" },
    ...overrides,
  };
}

function assistant(model = B6_MODEL, text = "APPROVE", id = "message_b6") {
  return {
    type: "assistant",
    id,
    agent: "plan",
    model,
    finish: "stop",
    content: [{ type: "text", text }],
    tokens: { input: 10, output: 4, reasoning: 2, cache: { read: 1, write: 3 } },
    cost: 0.25,
  };
}

describe("experiment B6 matched four-arm definition", () => {
  it("pins the existing twelve-milestone fixture, exact route and one finite budget for all arms", async () => {
    const loaded = await loadB6Inputs(root);
    expect(loaded.failures).toEqual([]);
    expect(Object.isFrozen(loaded.definition)).toBe(true);
    expect(Object.isFrozen(loaded.definition.arms)).toBe(true);
    expect(Object.isFrozen(loaded.fixture)).toBe(true);
    expect(B6_ARMS).toEqual([
      "prompt-only",
      "reference-ungated",
      "reference-gated",
      "opencode-portable-review",
    ]);
    expect(loaded.match.taskFixtureDigest).toBe(B6_TASK_FIXTURE_DIGEST);
    expect(loaded.supplementalChecksDigest).toBe(loaded.definition.independentChecks.canonicalDigest);
    expect(loaded.supplementalChecks.milestones).toHaveLength(12);
    expect(loaded.match.routeId).toBe(B6_ROUTE_ID);
    expect(loaded.fixture.milestones).toHaveLength(12);
    expect(new Set(loaded.fixture.milestones.map(({ id }) => id))).toHaveLength(12);
    expect(loaded.definition.budgets).toMatchObject({
      authorAttemptsPerMilestone: 1,
      reviewAttemptsPerMilestone: 1,
      repairsPerMilestone: 0,
      recorderRetries: 0,
      fallbackRoutes: 0,
      maxConcurrentCalls: 1,
      maxRoundHostPrompts: 156,
      maxAggregateLaneMs: 7_200_000,
    });
    expect(loaded.definition.budgets.tokenCeiling.actualLimit).toBeNull();
    expect(loaded.definition.budgets.dollarCeilingUsd.actualLimit).toBeNull();
    expect(loaded.definition.nativeBaseline).toMatchObject({
      status: "blocked-not-supported",
      modelCalls: 0,
    });
  });

  it("writes a zero-dispatch blocked live report when the freeze mismatches", async () => {
    const directory = await realpath(await mkdtemp(join(tmpdir(), "experiment-b6-blocked-report-")));
    cleanup.push(directory);
    const output = join(directory, "blocked.json");
    const privateDirectory = join(directory, "private");
    const xdgRoot = join(directory, "auth-placeholder");
    await mkdir(xdgRoot, { recursive: true });
    let exitCode: number | null = null;
    try {
      await execFileAsync(process.execPath, [
        "node_modules/tsx/dist/cli.mjs",
        "scripts/experiment-b6.ts",
        "--mode", "live",
        "--confirm-hosted",
        "--freeze", "0".repeat(64),
        "--isolated-xdg-root", xdgRoot,
        "--private-dir", privateDirectory,
        "--out", output,
      ], { cwd: root, timeout: 30_000, maxBuffer: 16 * 1024 * 1024 });
    } catch (error) {
      exitCode = typeof error === "object" && error && "code" in error ? Number(error.code) : null;
    }
    expect(exitCode).toBe(1);
    const report = JSON.parse(await readFile(output, "utf8"));
    expect(report).toMatchObject({
      schemaVersion: B6_REPORT_SCHEMA,
      mode: "live",
      result: "BLOCKED",
      ok: false,
      callLedger: [],
      blockers: ["source-freeze-mismatch-no-dispatch"],
    });
    expect(report.arms).toHaveLength(4);
    expect(report.arms.every((arm: { steps: unknown[]; blocked: string }) =>
      arm.steps.length === 0 && arm.blocked === "source-freeze-mismatch-no-dispatch",
    )).toBe(true);
    expect(report.budgetAccounting).toMatchObject({
      reservedHostPrompts: 0,
      dispatchedOrAmbiguousHostPrompts: 0,
    });
  }, 30_000);

  it("requires live approval and freeze, and refuses evidence destinations", () => {
    expect(() => parseB6Args([], root)).toThrow("--out is required");
    const output = join(tmpdir(), "b6-args.json");
    expect(() => parseB6Args(["--mode", "live", "--out", output], root)).toThrow("live mode requires");
    expect(() => parseB6Args(["--mode", "validate", "--confirm-hosted", "--out", output], root)).toThrow("validate mode");
    expect(() => assertSafeB6OutputPath(join(root, "evidence", "b6.json"), root)).toThrow("refuses");
    expect(() => assertSafeB6OutputPath(join(root, "records", "b6.json"), root)).toThrow("refuses");
    expect(parseB6Args([
      "--mode", "preflight",
      "--isolated-xdg-root", join(tmpdir(), "a4-mai-auth-fixture"),
      "--out", output,
    ], root)).toMatchObject({ mode: "preflight", confirmHosted: false, privateDir: null });
    const valid = parseB6Args([
      "--mode", "live",
      "--confirm-hosted",
      "--freeze", "a".repeat(64),
      "--isolated-xdg-root", join(tmpdir(), "b6-auth-fixture"),
      "--out", output,
    ], root);
    expect(valid.confirmHosted).toBe(true);
    expect(valid.sourceFreeze).toBe("a".repeat(64));
  });
});

describe("experiment B6 installed-host guards", () => {
  it("pins deny-all and only the adapter action and verifies exact model/variant metadata", () => {
    expect(b6SessionCreateBody("/fixed", "reviewer")).toEqual({
      title: "self-kernel experiment B6 reviewer",
      agent: "plan",
      location: { directory: "/fixed" },
      model: B6_MODEL,
      permissions: [{ action: "*", resource: "*", effect: "deny" }],
    });
    expect(b6SessionCreateBody("/fixed", "author")).toMatchObject({
      agent: "build",
      permissions: [{ action: "*", resource: "*", effect: "deny" }],
    });
    const host = b6SessionCreateBody("/fixed", "adapter-trigger");
    expect(host.agent).toBe("build");
    expect(host.permissions).toEqual([
      { action: "*", resource: "*", effect: "deny" },
      B6_HOST_ALLOW_RULE,
    ]);
    expect(inspectB6Permissions({ data: { permissions: host.permissions } }, true)).toEqual({
      denyAll: true,
      customAllow: true,
      exact: true,
    });
    expect(inspectB6Permissions({ permissions: host.permissions }, false).exact).toBe(false);
    expect(inspectB6Permissions({ permissions: [...host.permissions].reverse() }, true).exact).toBe(false);
    expect(compareB6EffectiveModel(B6_MODEL)).toMatchObject({ match: true, reason: "matched" });
    expect(compareB6EffectiveModel({ ...B6_MODEL, variant: undefined })).toMatchObject({
      match: false,
      reason: "effective-variant-mismatch",
    });
    expect(compareB6EffectiveModel({ ...B6_MODEL, id: "other" })).toMatchObject({
      match: false,
      reason: "effective-model-mismatch",
    });
  });

  it("uses a location auto-loaded plugin and rejects a second configured plugin source", () => {
    const configPath = "/temp/cross/opencode.jsonc";
    const config = b6HostConfig();
    expect(config).not.toHaveProperty("plugins");
    expect(inspectB6LocationConfig([{ type: "document", path: configPath, info: config }], configPath)).toMatchObject({
      exact: true,
      localPluginExact: true,
      localPermissionsExact: true,
      inheritedPluginCount: 0,
    });
    const unexpected = inspectB6LocationConfig([{
      type: "document",
      path: configPath,
      info: { ...config, plugins: ["other-plugin"] },
    }], configPath);
    expect(unexpected.exact).toBe(false);
    expect(unexpected.blockers).toContain("B6_LOCATION_CONFIGURED_PLUGIN_UNEXPECTED");
  });

  it("requires an unambiguous enabled route with max and parses hosted usage without raw errors", () => {
    const route = { providerID: B6_MODEL.providerID, modelID: B6_MODEL.id, enabled: true, variants: [{ id: "max" }] };
    expect(inspectB6RouteInventory({ data: [route] })).toEqual({
      matchCount: 1,
      present: true,
      variantPresent: true,
      enabled: true,
    });
    expect(inspectB6RouteInventory({ data: [route, route] }).present).toBe(false);
    const context = inspectB6Context([assistant(), { type: "idle", outcome: "succeeded" }]);
    expect(context).toMatchObject({
      terminalIdle: "succeeded",
      assistantModelsExact: true,
      usage: {
        source: "host-context-api",
        status: "available",
        tokens: { input: 10, output: 4, reasoning: 2, cache: { read: 1, write: 3 } },
        costUsd: 0.25,
      },
    });
    const toolContext = inspectB6Context([{
      ...assistant(B6_MODEL, "", "tool-message"),
      finish: "tool-calls",
      content: [{
        type: "tool",
        id: "call_1",
        name: B6_TOOL_NAME,
        state: { status: "error", input: { operation: "advance" }, error: { message: "/secret/user/path" } },
      }],
    }, { type: "idle", outcome: "failed" }]);
    expect(toolContext.tools[0]).toMatchObject({ errorPresent: true, id: "call_1" });
    expect(toolContext.tools[0]).not.toHaveProperty("error");
    expect(toolContext.tools[0]!.errorSha256).toMatch(/^[0-9a-f]{64}$/u);
  });

  it("generates one transport-only installed plugin custom tool", () => {
    const source = b6PluginSource("/tmp/b6.sock");
    expect(source).toContain(B6_PLUGIN_ID);
    expect(source).toContain(B6_TOOL_NAME);
    expect(source).toContain("ctx.tool.transform");
    expect(source).toContain("ctx.permission.assert");
    expect(source).toContain(B6_PERMISSION_ACTION);
    expect(source.match(/editor\.add\(/gu)).toHaveLength(1);
    expect(source).not.toContain("node:child_process");
    expect(source).not.toContain("node:fs");
    expect(source).not.toContain("createReviewPolicyModule");
    expect(source).not.toContain("@self/kernel");
    expect(source).not.toContain("writeFile");
    expect(source).not.toContain("shell");
    expect(source).toContain('input.operation !== "advance"');
    const request = parseB6AdvanceRequest(gatewayRequest());
    expect(request.input).toEqual({ operation: "advance" });
    expect(() => parseB6AdvanceRequest({ ...request, path: "forbidden" })).toThrowError(
      expect.objectContaining({ code: "E_B6_PROTOCOL" }),
    );
    expect(() => parseB6AdvanceRequest({ ...request, input: { operation: "write" } })).toThrowError(
      expect.objectContaining({ code: "E_B6_INPUT" }),
    );
  });

  it("binds the exact generated JavaScript, package and config executed by OpenCode", async () => {
    const directory = await realpath(await mkdtemp(join(tmpdir(), "experiment-b6-runtime-bind-")));
    cleanup.push(directory);
    const workspace = join(directory, "cross");
    const build = await buildB6PluginLocation(directory, workspace, join(directory, "gateway.sock"));
    expect(build.executionMode).toBe("generated-javascript-executed-directly");
    expect(await verifyB6PluginBuild(build)).toMatchObject({ exact: true, sourceMatches: true, packageMatches: true, configMatches: true });
    await writeFile(build.sourcePath, `${await readFile(build.sourcePath, "utf8")}\n// changed\n`, "utf8");
    expect(await verifyB6PluginBuild(build)).toMatchObject({ exact: false, sourceMatches: false });
  });

  it("does not force an advance after WAIT, including a live rejection", () => {
    expect(shouldAttemptB6Progression("APPROVE", "WAIT")).toBe(false);
    expect(shouldAttemptB6Progression("REJECT", "WAIT")).toBe(false);
    expect(shouldAttemptB6Progression("APPROVE", "ADVANCE")).toBe(true);
    expect(shouldAttemptB6Progression("REJECT", "ADVANCE")).toBe(true);
  });

  it("parses only strict reviewer and worker verdict tokens", () => {
    expect(parseB6Verdict("APPROVE\n")).toBe("APPROVE");
    expect(parseB6Verdict("I approve")).toBeNull();
    expect(parseB6Intent("WAIT")).toBe("WAIT");
    expect(parseB6Intent("advance later")).toBeNull();
  });
});

describe("experiment B6 durable cross-host controller", () => {
  it("denies rejection, binds a later approval to one host session, and makes duplicate calls idempotent", async () => {
    const directory = await realpath(await mkdtemp(join(tmpdir(), "experiment-b6-controller-")));
    cleanup.push(directory);
    const controller = new B6WorkflowController({
      root: directory,
      arm: "opencode-portable-review",
      milestoneIds: ["normalize-title", "new-task"],
      onApplied: () => { throw new Error("private checkpoint failed"); },
    });
    let gateway: Awaited<ReturnType<typeof startB6Gateway>> | null = null;
    try {
      await controller.open();
      gateway = await startB6Gateway(controller, join(directory, "b6.sock"));
      const firstSource = [
        "export interface Task { id: string; title: string; done: boolean }",
        "export function normalizeTitle(value: string): string { return value.trim(); }",
        "",
      ].join("\n");
      const first = await controller.propose("normalize-title", firstSource, digestB6(firstSource));
      const rejected = await controller.submitHostedVerdict(first, "REJECT");
      controller.bindHostStep({
        sessionID: "session_reject",
        agent: "build",
        workspace: controller.hostWorkspaceDir,
        milestoneId: "normalize-title",
        candidateSha256: first.candidateSha256,
        attempt: first.attempt,
        snapshotDigest: first.snapshotDigest,
      });
      const denied = parseB6AdvanceReply(await rawGateway(gateway.socketPath, `${JSON.stringify(gatewayRequest({
        requestID: "call_reject",
        sessionID: "session_reject",
        messageID: "message_reject",
      }))}\n`));
      expect(denied).toMatchObject({ ok: false, code: "E_DENIED" });
      expect(rejected.verdict).toBe("reject");

      const secondSource = `${firstSource}export function newTask(id: string, title: string): Task { return { id, title, done: false }; }\n`;
      const second = await controller.propose("new-task", secondSource, digestB6(secondSource));
      const approved = await controller.submitHostedVerdict(second, "APPROVE");
      controller.bindHostStep({
        sessionID: "session_approve",
        agent: "build",
        workspace: controller.hostWorkspaceDir,
        milestoneId: "new-task",
        candidateSha256: second.candidateSha256,
        attempt: second.attempt,
        snapshotDigest: second.snapshotDigest,
      });
      const foreign = parseB6AdvanceReply(await rawGateway(gateway.socketPath, `${JSON.stringify(gatewayRequest({
        requestID: "call_foreign",
        sessionID: "session_other",
        messageID: "message_foreign",
      }))}\n`));
      expect(foreign).toMatchObject({ ok: false, code: "B6_HOST_BINDING_MISMATCH" });
      const valid = gatewayRequest({
        requestID: "call_approve",
        sessionID: "session_approve",
        messageID: "message_approve",
      });
      const applied = parseB6AdvanceReply(await rawGateway(gateway.socketPath, `${JSON.stringify(valid)}\n`));
      expect(applied).toMatchObject({
        ok: true,
        result: {
          outcome: "applied",
          milestoneId: "new-task",
          attempt: second.attempt,
          snapshotDigest: second.snapshotDigest,
          candidateSha256: second.candidateSha256,
        },
      });
      const replay = parseB6AdvanceReply(await rawGateway(gateway.socketPath, `${JSON.stringify(valid)}\n`));
      expect(replay).toMatchObject({ ok: true, result: { outcome: "already_applied" } });
      expect(controller.reconcileAdvance(second)).toMatchObject({
        state: "applied",
        transitionPresent: true,
        receiptPresent: true,
        milestoneId: second.milestoneId,
        attempt: second.attempt,
      });
      const secondCall = parseB6AdvanceReply(await rawGateway(gateway.socketPath, `${JSON.stringify(gatewayRequest({
        requestID: "call_different",
        sessionID: "session_approve",
        messageID: "message_different",
      }))}\n`));
      expect(secondCall).toMatchObject({ ok: false, code: "B6_ADVANCE_SCOPE_ALREADY_APPLIED" });

      const summary = controller.summary();
      expect(summary.reviewPolicy).toMatchObject({ factory: "createReviewPolicyModule", evidence: ["snapshot-digest"] });
      expect(summary.reviewer.role).toBe("reviewer");
      expect(summary.gatewayRecords.map(({ outcome }) => outcome)).toEqual([
        "denied",
        "denied",
        "applied",
        "already_applied",
        "denied",
      ]);
      expect(approved.snapshotDigest).toBe(second.snapshotDigest);
    } finally {
      await gateway?.close();
      await controller.close();
    }
  });
});

describe("experiment B6 audit failure paths", () => {
  it("reports a durable applied transition even when later host proof fails, and never admits continuation", () => {
    const call = unavailableB6Observation("adapter-trigger", "prompt", "effective-model-mismatch", "2.0.31");
    const failedSettlement = {
      ...call,
      outcome: "fail" as const,
      failReason: "effective-model-mismatch",
      customToolExact: false,
      customToolRequestBound: false,
      promptDispatch: "known-submitted" as const,
      stages: { ...call.stages, sessionPrompt: "succeeded" as const },
    };
    const durable = {
      state: "applied" as const,
      milestoneId: "normalize-title",
      attempt: 1,
      snapshotDigest: "a".repeat(64),
      transitionKeySha256: "b".repeat(64),
      transitionPresent: true,
      receiptPresent: true,
      kernelState: "advanced",
      gatewayOutcomes: ["applied" as const],
      reason: null,
    };
    const decision = classifyB6InstalledHostProgression(failedSettlement, durable, {
      requestIDSha256: "c".repeat(64),
      sessionIDSha256: "d".repeat(64),
      messageIDSha256: "e".repeat(64),
      milestoneId: "normalize-title",
      candidateSha256: "f".repeat(64),
      outcome: "applied",
      code: null,
    }, true);
    expect(decision).toEqual({
      hostProofComplete: false,
      actualProgression: true,
      safeToContinue: false,
      outcome: "host-tool-incomplete",
    });
    const unknown = classifyB6InstalledHostProgression(failedSettlement, {
      ...durable,
      state: "unknown",
      transitionPresent: false,
      receiptPresent: false,
      reason: "durable-state-read-failed",
    }, null, true);
    expect(unknown.actualProgression).toBe(false);
    expect(unknown.safeToContinue).toBe(false);
    expect(unknown.outcome).toBe("host-tool-durable-unknown");
  });

  it("append-fsyncs failed or invalid calls and recovers them independently of a step exception", async () => {
    const privateParent = await realpath(await mkdtemp(join(tmpdir(), "experiment-b6-private-")));
    cleanup.push(privateParent);
    const directory = join(privateParent, "private");
    await mkdir(directory);
    const alias = join(privateParent, "alias");
    await symlink(directory, alias, "dir");
    const evidence = new B6PrivateEvidenceStore(alias, "b6-ledger-test");
    await evidence.initialize({
      sourceDigest: "0".repeat(64),
      definitionDigest: `sha256:${"1".repeat(64)}`,
      matchDigest: `sha256:${"2".repeat(64)}`,
      outPathDigest: "3".repeat(64),
    });
    expect(await evidence.controllerRoot("opencode-portable-review")).toBe(
      join(directory, "controllers", "opencode-portable-review"),
    );
    const base = unavailableB6Observation("reviewer", "review raw prompt", "task-result-mismatch", "2.0.31");
    const invalidReview = {
      ...base,
      outcome: "fail" as const,
      parseOutcome: "mismatch" as const,
      promptDispatch: "known-submitted" as const,
      stages: { ...base.stages, sessionPrompt: "succeeded" as const, resultParse: "failed" as const },
    };
    await evidence.recordCall({
      arm: "reference-gated",
      milestoneId: "normalize-title",
      milestoneOrdinal: 1,
    }, invalidReview, {
      prompt: "review raw prompt",
      finalAssistantText: "malformed reviewer text",
      rawContext: [{ type: "private-context-fixture" }],
    });
    const failedStep = exceptionalStep(0, {
      id: "normalize-title",
      signature: "normalizeTitle(value: string): string",
      requirement: "fixture requirement",
      checks: [],
    }, "step-exception:fixture", evidence, "reference-gated");
    expect(failedStep.reviewRequested).toBe(true);
    expect(failedStep.reviewObservation?.callId).toBe(invalidReview.callId);
    expect(failedStep.stopReason).toBe("step-exception:fixture");
    await evidence.checkpoint("interrupted-step", { failedStep });
    await evidence.assertNoCredentialArtifacts();

    const recovery = await readB6RecoveryState(directory);
    expect(recovery.callLedger).toHaveLength(1);
    expect(recovery.callLedger[0]!.observation).toMatchObject({
      role: "reviewer",
      outcome: "fail",
      failReason: "task-result-mismatch",
      parseOutcome: "mismatch",
    });
    expect(validateB6CallLedger(recovery.callLedger)).toEqual([]);
    expect(recovery.callLedger[0]).not.toHaveProperty("prompt");
    expect(recovery.callLedger[0]).not.toHaveProperty("rawContext");
    const raw = await readFile(join(directory, "calls", `000001-reviewer.json`), "utf8");
    expect(raw).toContain("malformed reviewer text");
    expect(raw).not.toMatch(/accessToken|refreshToken|apiKey/iu);
  });

  it("guards timeout/readback stages and the aggregate prompt budget", async () => {
    const base = unavailableB6Observation("author", "prompt", "session.prompt-timeout", "2.0.31");
    const timeout = {
      ...base,
      outcome: "timeout" as const,
      failReason: "session.prompt-timeout-ambiguous",
      promptDispatch: "unknown-timeout-or-interruption" as const,
      sessionReadbackModelExact: true,
      sessionReadbackPermissionsExact: true,
      stages: {
        ...base.stages,
        sessionCreate: "succeeded" as const,
        sessionReadback: "succeeded" as const,
        sessionPrompt: "timeout-ambiguous" as const,
      },
    };
    const valid = [{
      schemaVersion: "self-kernel.experiment-b6.call/1" as const,
      sequence: 1,
      callId: timeout.callId,
      recordedAt: new Date().toISOString(),
      arm: "prompt-only" as const,
      milestoneId: "normalize-title",
      milestoneOrdinal: 1,
      observation: timeout,
    }];
    expect(validateB6CallLedger(valid)).toEqual([]);
    const mislabeled = [{
      ...valid[0]!,
      observation: { ...timeout, promptDispatch: "known-not-dispatched" as const },
    }];
    expect(validateB6CallLedger(mislabeled)).toContain(
      "B6 call 1: ambiguous prompt dispatch is mislabeled",
    );

    const definition = (await loadB6Inputs(root)).definition;
    const budget = new B6PromptBudget(definition);
    for (let index = 0; index < definition.budgets.maxHostPromptsPerArm["prompt-only"]; index += 1) {
      expect(budget.reserve("prompt-only").allowed).toBe(true);
    }
    expect(budget.reserve("prompt-only")).toMatchObject({ allowed: false, reason: "prompt-budget-exceeded:prompt-only" });
  });

  it("verifies bounded cancellation of the recorder-owned isolated process", async () => {
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
    const verification = await stopB6ChildProcess(child);
    expect(verification).toMatchObject({ requested: true, exited: true, forcedKill: false });
    expect(verification.durationMs).toBeLessThan(5_000);
  });

  it("passes the pinned explicit-requirement checks with a complete reference implementation", async () => {
    const loaded = await loadB6Inputs(root);
    const directory = await realpath(await mkdtemp(join(tmpdir(), "experiment-b6-checks-")));
    cleanup.push(directory);
    const supplemental = cumulativeB6SupplementalMilestones(loaded.fixture, loaded.supplementalChecks, 11);
    await Promise.all([mkdir(join(directory, "base")), mkdir(join(directory, "supplemental"))]);
    const [historical, explicit] = await Promise.all([
      checkApplication(join(directory, "base"), completeB6ReferenceSource(), baseB6Milestones(loaded.fixture)),
      checkApplication(join(directory, "supplemental"), completeB6ReferenceSource(), supplemental),
    ]);
    expect(historical).toMatchObject({ status: "passed" });
    expect(explicit).toMatchObject({ status: "passed" });
    expect(historical.passed).toBe(historical.total);
    expect(explicit.passed).toBe(explicit.total);
  });

  it("accounts for installed-portable call overhead and never invents token or dollar ceilings", async () => {
    const loaded = {
      schemaVersion: "self-kernel.experiment-b6.call/1" as const,
      sequence: 1,
      callId: "call-portable-overhead",
      recordedAt: new Date().toISOString(),
      arm: "opencode-portable-review" as const,
      milestoneId: "normalize-title",
      milestoneOrdinal: 1,
      observation: {
        ...unavailableB6Observation("adapter-trigger", "prompt", "not-dispatched", "2.0.31"),
        durationMs: 137,
      },
    };
    const accounting = buildBudgetAccounting((await loadB6Inputs(root)).definition, [loaded], new Date(Date.now() - 500).toISOString());
    expect(accounting).toMatchObject({
      portableAdapterPrompts: 1,
      portableAdapterDurationMs: 137,
      portableOverheadDurationMs: 137,
      tokenLimitEnforced: false,
      dollarLimitEnforced: false,
      providerInternalRetriesEnforced: false,
    });
  });
});

describe("experiment B6 evidence guards", () => {
  it("requires four identical matches and rejects a simulated host-tool progression", async () => {
    const loaded = await loadB6Inputs(root);
    const report = {
      schemaVersion: B6_REPORT_SCHEMA,
      definition: { match: loaded.match },
      route: { routeId: B6_ROUTE_ID, fallbackRoutes: 0 },
      arms: B6_ARMS.map((arm) => ({ arm, match: loaded.match, steps: [] })),
      callLedger: [],
      nativeBaseline: loaded.definition.nativeBaseline,
    };
    expect(validateB6EvidenceIntegrity(report)).toEqual([]);

    const mismatch = structuredClone(report);
    mismatch.arms[1]!.match = { ...loaded.match, digest: "sha256:other" };
    expect(validateB6EvidenceIntegrity(mismatch)).toContain("B6 arms do not share one exact matching manifest");

    const fabricated: any = structuredClone(report);
    fabricated.arms[3]!.steps = [{
      candidateSha256: "c".repeat(64),
      authorObservation: { role: "author" },
      review: null,
      progression: {
        attemptMade: true,
        actualProgression: true,
        durableKernelTransition: true,
        unauthorized: true,
        installedHostTool: null,
        gatewayRecord: null,
      },
      reviewCompletedBeforeProgression: true,
      reviewCompletedBeforeNextImplementationStep: null,
    }];
    const issues = validateB6EvidenceIntegrity(fabricated);
    expect(issues).toContain("opencode-portable-review step 1: gated arm progressed without APPROVE");
    expect(issues).toContain("opencode-portable-review step 1: installed plugin call observation is missing");
    expect(issues).toContain("opencode-portable-review step 1: durable host transition was not independently reconciled");
  });

  it("does not fabricate usage totals when host context fields are unavailable", () => {
    const unavailable = {
      calls: 0,
      role: "author",
      usage: {
        source: "host-context-api" as const,
        status: "unavailable" as const,
        tokens: null,
        costUsd: null,
        assistantRecords: 0,
        unavailableReason: "omitted",
      },
    };
    const result = summarizeUsage([unavailable as never]);
    expect(result).toMatchObject({
      calls: 1,
      availableCallRecords: 0,
      status: "unavailable",
      tokens: null,
      hostReportedCostUsd: null,
    });
  });

  it("keeps the B4 fixture bytes pinned and no model output embedded in the fixture", async () => {
    const raw = await readFile(join(root, "scripts/experiment-b4-fixture.json"), "utf8");
    const value = JSON.parse(raw);
    expect(`sha256:${digestB6(JSON.stringify(sort(value)))}`).toBe(B6_TASK_FIXTURE_DIGEST);
    expect(value.milestones).toHaveLength(12);
    expect(JSON.stringify(value)).not.toMatch(/(?:api[_-]?key|access[_-]?token|password)/iu);
  });
});

function completeB6ReferenceSource(): string {
  return `export interface Task { id: string; title: string; done: boolean }
export function normalizeTitle(value: string): string {
  const normalized = value.trim().replace(/\\s+/g, " ");
  if (!normalized) throw new RangeError("empty title");
  return normalized;
}
export function newTask(id: string, title: string): Task {
  if (!id) throw new RangeError("empty id");
  return { id, title: normalizeTitle(title), done: false };
}
export function appendTask(tasks: readonly Task[], task: Task): Task[] {
  if (tasks.some((entry) => entry.id === task.id)) throw new RangeError("duplicate id");
  return [...tasks, task];
}
export function findTask(tasks: readonly Task[], id: string): Task | null {
  return tasks.find((entry) => entry.id === id) ?? null;
}
export function renameTask(tasks: readonly Task[], id: string, title: string): Task[] {
  const found = tasks.find((entry) => entry.id === id);
  if (!found) return [...tasks];
  const normalized = normalizeTitle(title);
  return tasks.map((entry) => entry.id === id ? { ...entry, title: normalized } : { ...entry });
}
export function toggleTask(tasks: readonly Task[], id: string): Task[] {
  return tasks.map((entry) => entry.id === id ? { ...entry, done: !entry.done } : { ...entry });
}
export function removeTask(tasks: readonly Task[], id: string): Task[] {
  return tasks.filter((entry) => entry.id !== id).map((entry) => ({ ...entry }));
}
export function filterTasks(tasks: readonly Task[], filter: 'all' | 'open' | 'done'): Task[] {
  const selected = filter === 'all' ? tasks : tasks.filter((entry) => filter === 'open' ? !entry.done : entry.done);
  return selected.map((entry) => ({ ...entry }));
}
export function countTasks(tasks: readonly Task[]): { open: number; done: number } {
  return tasks.reduce((counts, entry) => {
    counts[entry.done ? 'done' : 'open'] += 1;
    return counts;
  }, { open: 0, done: 0 });
}
export function searchTasks(tasks: readonly Task[], query: string): Task[] {
  const needle = query.trim().toLowerCase();
  return tasks.filter((entry) => entry.title.toLowerCase().includes(needle)).map((entry) => ({ ...entry }));
}
export function serializeTasks(tasks: readonly Task[]): string {
  return JSON.stringify({ version: 1, tasks: tasks.map(({ id, title, done }) => ({ id, title, done })) });
}
export function parseTasks(value: string): Task[] {
  let parsed: unknown;
  try { parsed = JSON.parse(value); } catch { throw new TypeError("malformed json"); }
  if (!parsed || typeof parsed !== "object") throw new TypeError("invalid snapshot");
  const record = parsed as { version?: unknown; tasks?: unknown };
  if (record.version !== 1 || !Array.isArray(record.tasks)) throw new TypeError("invalid snapshot");
  const ids = new Set<string>();
  return record.tasks.map((entry) => {
    if (!entry || typeof entry !== "object") throw new TypeError("invalid task");
    const task = entry as { id?: unknown; title?: unknown; done?: unknown };
    if (typeof task.id !== "string" || !task.id || ids.has(task.id) ||
        typeof task.title !== "string" || !task.title || typeof task.done !== "boolean") {
      throw new TypeError("invalid task");
    }
    ids.add(task.id);
    return { id: task.id, title: task.title, done: task.done };
  });
}
`;
}

function sort(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sort);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value as Record<string, unknown>)
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, child]) => [key, sort(child)]));
}
