import { describe, expect, it, vi } from "vitest";
import {
  grantCovers,
  validateManifest,
  type ExtensionManifest,
  type ToolActionRequest,
} from "@self/contracts";
import type { ObservationEvent } from "@self/contracts";
import {
  CapabilityBroker,
  Kernel,
  type KernelModule,
  type ModuleInitContext,
} from "@self/kernel";
import {
  createTestKernel,
  makeArtifacts,
  policyManifest,
  policyModule,
  tempDir,
} from "./helpers.js";

describe("minimal local profile", () => {
  it("local tool work does not require a network review port", async () => {
    const kernel = Kernel.open({
      kernelId: "local-kernel",
      stateDir: await tempDir("self-local-profile"),
    });
    kernel.createRun({
      runId: "local-run",
      workerKernelId: "local-kernel",
      workerIdentity: "local",
      roles: ["worker"],
    });
    const outcome = await kernel.executeTool({
      runId: "local-run",
      action: { actionId: "local", kind: "read", payload: { path: "a" } },
    });
    expect(outcome.status).toBe("succeeded");
    expect(kernel.events("local-run").some((event) => event.type === "review.dispatched")).toBe(false);
    await kernel.close();
  });
});

describe("C09-03 capability request and grant boundary", () => {
  it("keeps broker grants separate from registration and module copies", async () => {
    const kernel = Kernel.open({
      kernelId: "worker",
      stateDir: await tempDir("self-grant-copy"),
      capabilityPolicy: () => false,
    });
    const runId = kernel.createRun({
      workerKernelId: "worker", workerIdentity: "local", roles: ["worker"],
    }).runId;
    const module = policyModule("test.grant-copy", async () => ({ kind: "allow" }), {
      requires: ["artifact.snapshot.read.v1"],
      permissions: { required: [], optional: [{ capability: "artifact.read", scope: "current-run" }] },
    });
    kernel.registerModule(module).grants.push({
      capability: "artifact.read",
      scope: { kind: "run", runId },
      grantedAt: new Date().toISOString(),
      grantedBy: "test",
    });
    expect(kernel.host.checkCapability(module.manifest.id, "artifact.read", { kind: "run", runId }))
      .toMatchObject({ ok: false });
    await kernel.close();
  });

  it("uses deny-all as the broker default, not the extension manifest", () => {
    const broker = new CapabilityBroker({
      kernelId: "k",
      currentRunId: "run-1",
      nowIso: new Date().toISOString(),
    });
    const result = broker.resolve(
      policyManifest("test.default-deny", {
        permissions: {
          required: [{ capability: "artifact.read", scope: "current-run" }],
          optional: [],
        },
      }),
    );
    expect(result.grants).toHaveLength(0);
    expect(result.missingRequired).toHaveLength(1);
  });

  it("resolves a current-run read only for snapshots from that run", () => {
    expect(
      grantCovers(
        { kind: "run", runId: "run-1" },
        { kind: "snapshot", digest: "a".repeat(64), runId: "run-1" },
      ),
    ).toBe(true);
    expect(
      grantCovers(
        { kind: "run", runId: "run-1" },
        { kind: "snapshot", digest: "a".repeat(64), runId: "run-2" },
      ),
    ).toBe(false);
  });

  it("host snapshot service enforces a concrete current-run binding", async () => {
    let moduleContext: ModuleInitContext | undefined;
    const manifest = policyManifest("test.snapshot-reader", {
      requires: ["artifact.snapshot.read.v1"],
      permissions: {
        required: [{ capability: "artifact.read", scope: "current-run" }],
        optional: [],
      },
    });
    const module: KernelModule = {
      manifest,
      async init(context) {
        moduleContext = context;
      },
      async handle() {
        return { kind: "allow" };
      },
      async shutdown() {},
    };
    const { kernel, dir, runId } = await createTestKernel({ modules: [module] });
    const boundSource = await makeArtifacts(dir, { "evidence.txt": "bound" });
    const bound = await kernel.artifacts.createSnapshot({
      runId,
      milestoneId: "bound",
      sourceDir: boundSource,
    });
    kernel.store.putSnapshot(bound);
    expect(
      Buffer.from(await moduleContext!.services.readSnapshot(bound.digest, "evidence.txt"))
        .toString("utf8"),
    ).toBe("bound");
    moduleContext!.grants.length = 0;
    expect(await moduleContext!.services.readSnapshot(bound.digest, "evidence.txt")).toBeDefined();

    const foreignSource = await makeArtifacts(dir, { "evidence.txt": "foreign" });
    const foreign = await kernel.artifacts.createSnapshot({
      runId: "run-other",
      milestoneId: "foreign",
      sourceDir: foreignSource,
    });
    await expect(
      moduleContext!.services.readSnapshot(foreign.digest, "evidence.txt"),
    ).rejects.toMatchObject({ code: "E_CAPABILITY_DENIED" });
    await kernel.close();
  });

  it("rejects an unknown experimental profile instead of claiming compatibility", () => {
    const manifest = policyManifest("test.unknown-profile", {
      contract: {
        api: "self.kernel",
        range: ">=0.1.0 <0.2.0",
        profile: "everything.v9",
      },
    });
    const result = validateManifest(manifest);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.issues).toContainEqual({
        path: "/contract/profile",
        message: "profile everything.v9 is not supported",
      });
    }
  });

  it("rejects an invalid manifest direction instead of silently dropping it", () => {
    const manifest = policyManifest("test.bad-requires", {
      requires: ["policy.evaluate.v1"],
    });
    const validation = validateManifest(manifest);
    expect(validation.ok).toBe(false);
    if (!validation.ok) {
      expect(validation.issues.some((issue) => issue.path === "/requires")).toBe(true);
    }
  });

  it("a missing required grant prevents activation with observable failed state", async () => {
    const module = policyModule("test.required-grant", async () => ({ kind: "allow" }), {
      permissions: {
        required: [{ capability: "artifact.read", scope: "current-run" }],
        optional: [],
      },
    });
    const { kernel, runId } = await createTestKernel({
      modules: [module],
      capabilityPolicy: () => false,
    });
    expect(kernel.store.getExtension(module.manifest.id)).toMatchObject({
      state: "failed",
    });
    expect(kernel.store.getExtension(module.manifest.id)?.lastError).toContain(
      "missing required capabilities",
    );
    expect(
      kernel
        .events(runId)
        .find((event) => event.type === "extension.failed")?.data,
    ).toMatchObject({ code: "E_CAPABILITY_DENIED" });
    const events = kernel.events(runId).map((event) => event.type);
    expect(events).not.toContain("extension.activated");
    await kernel.close();
  });
});

describe("C09-04 unsupported mandatory property", () => {
  it("rejects a memory limit that the runtime cannot enforce", () => {
    const manifest = policyManifest("test.memory-limit", {
      limits: {
        decisionTimeoutMs: 100,
        maxConcurrentDecisions: 1,
        maxMemoryBytes: 1024,
      },
    });
    const validation = validateManifest(manifest);
    expect(validation.ok).toBe(false);
    if (!validation.ok) {
      expect(validation.issues.some((issue) => issue.path === "/limits/maxMemoryBytes")).toBe(true);
    }
  });

  it("refuses the declared-but-unimplemented confined-Wasm trust class", async () => {
    const manifest = {
      ...policyManifest("test.confined-wasm"),
      runtime: {
        kind: "wasm-component",
        component: "./policy.wasm",
        trustClass: "confined-wasm",
        runtime: "wasmtime",
      },
    } satisfies ExtensionManifest;
    const validation = validateManifest(manifest);
    expect(validation.ok).toBe(true);

    const module = {
      manifest,
      async init() {},
      async handle() {
        return { kind: "allow" };
      },
      async shutdown() {},
    };
    const { kernel } = await createTestKernel({ modules: [module] });
    expect(kernel.store.getExtension(manifest.id)).toMatchObject({ state: "failed" });
    expect(kernel.store.getExtension(manifest.id)?.lastError).toContain(
      "confined-wasm runtime is not implemented",
    );
    expect(
      kernel.events().find((event) => event.type === "extension.failed")?.data,
    ).toMatchObject({ code: "E_UNSUPPORTED_TRUST_CLASS" });
    expect(kernel.host.isActive(manifest.id)).toBe(false);
    await kernel.close();
  });
});

describe("C09-13 in-process request budget", () => {
  it("bounds queued host invocations as well as active concurrency", async () => {
    let release: (() => void) | undefined;
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const handler = vi.fn(async () => {
      await blocked;
      return { kind: "allow" as const };
    });
    const { kernel, runId } = await createTestKernel({
      modules: [
        policyModule("test.queue-bound", handler, {
          limits: { decisionTimeoutMs: 500, maxConcurrentDecisions: 1 },
        }),
      ],
    });
    const request = {
      kind: "tool" as const,
      runId,
      action: { actionId: "q", kind: "read" as const, payload: {} },
      worker: { kernelId: "worker-1", identity: "worker", roles: ["worker"] },
      context: {},
    };
    const active = kernel.host.invoke("test.queue-bound", "policy.evaluate.v1", request);
    await new Promise((resolve) => setTimeout(resolve, 5));
    const queued = kernel.host.invoke("test.queue-bound", "policy.evaluate.v1", request);
    await expect(
      kernel.host.invoke("test.queue-bound", "policy.evaluate.v1", request),
    ).rejects.toMatchObject({ code: "E_BUDGET_EXCEEDED" });
    release?.();
    await Promise.all([active, queued]);
    expect(handler).toHaveBeenCalledTimes(2);
    await kernel.close();
  });

  it("rejects an oversized policy request before the extension handler runs", async () => {
    const handler = vi.fn(async () => ({ kind: "allow" as const }));
    const { kernel, runId } = await createTestKernel({
      modules: [
        policyModule("test.request-bound", handler, {
          limits: {
            decisionTimeoutMs: 100,
            maxConcurrentDecisions: 1,
            maxRequestBytes: 32,
          },
        }),
      ],
    });
    const outcome = await kernel.executeTool({
      runId,
      action: {
        actionId: "oversize-request",
        kind: "write",
        payload: { content: "x".repeat(100) },
      },
    });
    expect(outcome.status).toBe("denied");
    expect(handler).not.toHaveBeenCalled();
    expect(kernel.events(runId).filter((event) => event.type === "tool.effect")).toHaveLength(0);
    await kernel.close();
  });
});

describe("C09-09 protected cancellation", () => {
  it("a pre-aborted tool call is cancelled before policy and the executor", async () => {
    const policy = vi.fn(async () => ({ kind: "allow" as const }));
    const executor = vi.fn(async (action: ToolActionRequest) => ({
      actionId: action.actionId,
      status: "succeeded" as const,
    }));
    const { kernel, runId } = await createTestKernel({
      modules: [policyModule("test.cancel-policy", policy)],
      toolExecutor: executor,
    });
    const outcome = await kernel.executeTool({
      runId,
      signal: AbortSignal.abort(new Error("user stopped")),
      action: { actionId: "cancel-before", kind: "read", payload: { path: "a" } },
    });
    expect(outcome.status).toBe("cancelled");
    expect(policy).not.toHaveBeenCalled();
    expect(executor).not.toHaveBeenCalled();
    expect(kernel.events(runId).filter((event) => event.type === "tool.effect")).toHaveLength(0);
    expect(kernel.events(runId).filter((event) => event.type === "tool.cancelled")).toHaveLength(1);
    await kernel.close();
  });

  it("concurrent delivery of one action id executes the tool effect once", async () => {
    let calls = 0;
    const executor = vi.fn(async (action: ToolActionRequest) => {
      calls += 1;
      await new Promise((resolve) => setTimeout(resolve, 15));
      return { actionId: action.actionId, status: "succeeded" as const };
    });
    const { kernel, runId } = await createTestKernel({ toolExecutor: executor });
    const action = {
      actionId: "same-action",
      kind: "read" as const,
      payload: { path: "a" },
    };
    const [first, second] = await Promise.all([
      kernel.executeTool({ runId, action }),
      kernel.executeTool({ runId, action }),
    ]);
    expect(calls).toBe(1);
    expect([first, second].filter((outcome) => outcome.alreadyApplied === true)).toHaveLength(1);
    expect(kernel.events(runId).filter((event) => event.type === "tool.effect")).toHaveLength(1);
    await kernel.close();
  });
});

describe("observation is non-authoritative", () => {
  it("a throwing observation sink cannot change a protected decision", async () => {
    const failing: { emit(event: ObservationEvent): void } = {
      emit() {
        throw new Error("telemetry disk is full");
      },
    };
    const { kernel, runId } = await createTestKernel({ observations: failing });
    const outcome = await kernel.executeTool({
      runId,
      action: { actionId: "observation-safe", kind: "read", payload: { path: "a" } },
    });
    expect(outcome.status).toBe("succeeded");
    expect(kernel.events(runId).filter((event) => event.type === "tool.effect")).toHaveLength(1);
    await kernel.close();
  });
});
