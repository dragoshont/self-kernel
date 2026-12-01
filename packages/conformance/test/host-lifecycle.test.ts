import { describe, expect, it } from "vitest";
import type { ExtensionManifest, ObservationEvent, PolicyDecision } from "@self/contracts";
import {
  Kernel,
  KernelError,
  type KernelModule,
  type ModuleInitContext,
  type ModuleServices,
} from "@self/kernel";
import { policyModule, tempDir } from "./helpers.js";

interface GatedInitModule {
  module: KernelModule;
  calls: string[];
  initStarted: Promise<void>;
  releaseInit: () => void;
  heldServices: () => ModuleServices;
}

/**
 * An in-process extension whose `init` blocks until the test releases it,
 * so close() can be started while activation is still in flight.
 */
function gatedInitModule(id: string): GatedInitModule {
  const calls: string[] = [];
  let markStarted!: () => void;
  const initStarted = new Promise<void>((resolve) => {
    markStarted = resolve;
  });
  let release!: () => void;
  const initGate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let services!: ModuleServices;
  const manifest: ExtensionManifest = {
    manifestVersion: "0.1",
    id,
    version: "0.1.0",
    classification: "observation",
    priority: 100,
    contract: {
      api: "self.kernel",
      range: ">=0.1.0 <0.2.0",
      profile: "milestone-policy.v1",
    },
    runtime: { kind: "in-process", trustClass: "trusted-native" },
    provides: [],
    requires: [],
    permissions: { required: [], optional: [] },
    lifecycle: { activateOn: ["run.start"], reloadDuringRun: false },
    failure: { crash: "optional", decisionTimeout: "optional" },
    // Long enough that the activation itself, not the timeout, gates close.
    limits: { decisionTimeoutMs: 5000, maxConcurrentDecisions: 1 },
    provenance: {
      license: "UNSPECIFIED",
      sourceRevision: "test",
      artifactDigest: "sha256:test",
    },
  };
  const module: KernelModule = {
    manifest,
    async init(context: ModuleInitContext): Promise<void> {
      calls.push("init");
      services = context.services;
      markStarted();
      await initGate;
      calls.push("init-resolved");
    },
    async handle(): Promise<undefined> {
      return undefined;
    },
    async shutdown(): Promise<void> {
      calls.push("shutdown");
    },
  };
  return {
    module,
    calls,
    initStarted,
    releaseInit: () => release(),
    heldServices: () => services,
  };
}

function lifecycleKernel(dir: string, events?: ObservationEvent[]): Kernel {
  return Kernel.open({
    kernelId: "lifecycle-worker",
    stateDir: dir,
    review: {
      async requestReview() {
        throw new Error("not used");
      },
      async verifyResult() {
        throw new Error("not used");
      },
    },
    reviewerIds: ["reviewer-1"],
    observations: events ? { emit: (event) => void events.push(event) } : undefined,
    // Test host policy is explicit. Production Kernel defaults to deny-all.
    capabilityPolicy: () => true,
  });
}

function createRun(kernel: Kernel): string {
  const runId = "run-lifecycle";
  kernel.createRun({
    runId,
    workerKernelId: "lifecycle-worker",
    workerIdentity: "worker",
    roles: ["worker"],
  });
  return runId;
}

describe("host lifecycle shutdown", () => {
  it("close joins an in-flight in-process init before the store closes", async () => {
    const dir = await tempDir("self-host-lifecycle");
    const events: ObservationEvent[] = [];
    const kernel = lifecycleKernel(dir, events);
    const runId = createRun(kernel);
    const slow = gatedInitModule("test.slow-init");
    kernel.registerModule(slow.module);

    const activation = kernel.activateAll("run.start");
    await slow.initStarted;
    const closing = kernel.close();
    // Concurrent closes join the same teardown instead of returning early.
    const joinedClose = kernel.close();
    // Let teardown reach the join point while init is still pending.
    await new Promise((resolve) => setTimeout(resolve, 25));

    // The store is still open exactly because close waits for init.
    expect(kernel.events(runId).length).toBeGreaterThan(0);
    expect(kernel.host.isActive("test.slow-init")).toBe(false);
    // A service use from the half-initialized module fails cleanly with the
    // store still untouched.
    expect(() => slow.heldServices().emit("late-observation", {})).toThrowError(
      /shutting down/,
    );
    try {
      slow.heldServices().emit("late-observation", {});
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(KernelError);
      expect((error as KernelError).code).toBe("E_PROTOCOL");
    }

    slow.releaseInit();
    await Promise.all([activation, closing, joinedClose]);

    // Normal activation/termination semantics survive the join: the init
    // finished, the extension activated and was then shut down.
    expect(slow.calls).toEqual(["init", "init-resolved", "shutdown"]);
    const types = events.map((event) => event.type);
    expect(types).toContain("extension.activated");
    expect(types).toContain("extension.stopped");
    // Only after the join did the store close.
    expect(() => kernel.events(runId)).toThrow();
  });

  it("activation attempted during close fails without starting module init", async () => {
    const dir = await tempDir("self-host-lifecycle");
    const kernel = lifecycleKernel(dir);
    createRun(kernel);
    const late = gatedInitModule("test.late-init");
    kernel.registerModule(late.module);

    const closing = kernel.close();
    const result = await kernel.activateAll("run.start");
    expect(result.activated).toEqual([]);
    expect(result.failed).toHaveLength(1);
    expect(result.failed[0]).toMatchObject({ extensionId: "test.late-init" });
    expect(result.failed[0].error).toMatch(/shutting down/);
    await expect(kernel.host.activate("test.late-init")).rejects.toThrowError(
      /shutting down/,
    );
    await closing;
    expect(late.calls).toEqual([]);
    expect(kernel.host.isActive("test.late-init")).toBe(false);
  });
});

describe("manual activation trigger", () => {
  it("activates only extensions that declare the exact trigger", async () => {
    const dir = await tempDir("self-host-lifecycle");
    const kernel = lifecycleKernel(dir);
    createRun(kernel);
    const allowHandler = async (): Promise<PolicyDecision> => ({ kind: "allow" });
    const lifecycleOnly = (
      activateOn: ExtensionManifest["lifecycle"]["activateOn"],
    ): Partial<ExtensionManifest> => ({
      classification: "observation",
      provides: [],
      lifecycle: { activateOn, reloadDuringRun: false },
    });
    const manualOnly = policyModule("test.manual-only", allowHandler, lifecycleOnly(["manual"]));
    const reviewOnly = policyModule("test.review-only", allowHandler, lifecycleOnly(["review.request"]));
    const runStart = policyModule("test.run-start", allowHandler, lifecycleOnly(["run.start"]));
    for (const module of [manualOnly, reviewOnly, runStart]) {
      kernel.registerModule(module);
    }

    // An event trigger never activates a manual-only extension.
    const onRunStart = await kernel.activateAll("run.start");
    expect(onRunStart.activated).toEqual(["test.run-start"]);
    expect(onRunStart.failed).toEqual([]);
    expect(kernel.host.isActive("test.manual-only")).toBe(false);
    expect(kernel.host.isActive("test.review-only")).toBe(false);

    // An untriggered sweep covers event-driven extensions only.
    const sweep = await kernel.activateAll();
    expect(sweep.activated).toEqual(["test.review-only"]);
    expect(kernel.host.isActive("test.manual-only")).toBe(false);

    // Only an explicit "manual" activation matches the manual trigger.
    const explicit = await kernel.activateAll("manual");
    expect(explicit.activated).toEqual(["test.manual-only"]);

    // A direct activate() is the other sanctioned manual path.
    const manualDirect = policyModule("test.manual-direct", allowHandler, lifecycleOnly(["manual"]));
    kernel.registerModule(manualDirect);
    await kernel.host.activate("test.manual-direct");
    expect(kernel.host.isActive("test.manual-direct")).toBe(true);
    expect(kernel.host.isActive("test.manual-only")).toBe(true);
    await kernel.close();
  });
});
