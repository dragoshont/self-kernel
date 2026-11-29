import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { ExtensionManifest } from "@self/contracts";
import { Kernel } from "@self/kernel";
import { makeArtifacts, tempDir } from "./helpers.js";

const fixture = fileURLToPath(
  new URL("./fixtures/process-extension.mjs", import.meta.url),
);

function rpcManifest(mode: string): ExtensionManifest {
  return {
    manifestVersion: "0.1",
    id: "test.rpc-policy",
    version: "0.1.0",
    classification: "authorization",
    priority: 10,
    contract: {
      api: "self.kernel",
      range: ">=0.1.0 <0.2.0",
      profile: "milestone-policy.v1",
    },
    runtime: {
      kind: "rpc-process",
      protocol: "self.extension-rpc.v1",
      trustClass: "trusted-native",
      command: [process.execPath, fixture],
    },
    provides: ["policy.evaluate.v1"],
    requires: [],
    permissions: { required: [], optional: [] },
    lifecycle: { activateOn: ["run.start"], reloadDuringRun: false },
    failure: { crash: "deny", decisionTimeout: "deny", protocolError: "deny" },
    limits: {
      decisionTimeoutMs: 50,
      maxConcurrentDecisions: 1,
      maxRequestBytes: 64 * 1024,
    },
    provenance: {
      license: "UNSPECIFIED",
      sourceRevision: `rpc-fixture-2026-11-29:${mode}`,
      artifactDigest: "sha256:test-rpc-fixture",
    },
  };
}

function rpcKernel(dir: string): Kernel {
  return Kernel.open({
    kernelId: "rpc-worker",
    stateDir: dir,
    workerSpiffeId: "spiffe://self.local/kernel/rpc-worker",
    review: {
      async requestReview() {
        throw new Error("not used");
      },
      async verifyResult() {
        throw new Error("not used");
      },
    },
  });
}

async function proposalFor(mode: string) {
  const dir = await tempDir("self-rpc");
  const kernel = rpcKernel(dir);
  kernel.createRun({
    runId: "run-rpc",
    workerKernelId: "rpc-worker",
    workerIdentity: "worker",
    roles: ["worker"],
  });
  const observationManifest: ExtensionManifest = {
    ...rpcManifest(mode),
    id: "test.optional-observation",
    classification: "observation",
    priority: 1,
    runtime: { kind: "in-process", trustClass: "trusted-native" },
    provides: [],
    failure: { crash: "optional", decisionTimeout: "optional" },
  };
  kernel.registerModule({
    manifest: observationManifest,
    async init() {},
    async handle() {
      return undefined;
    },
    async shutdown() {},
  });
  const manifest = rpcManifest(mode);
  kernel.registerProcess({
    manifest,
    command: [process.execPath, fixture],
    env: { SELF_RPC_MODE: mode },
  });
  const activation = await kernel.activateAll("run.start");
  expect(activation.failed).toEqual([]);
  const source = await makeArtifacts(dir, { "a.txt": "x" });
  const proposal = await kernel.proposeMilestone({
    runId: "run-rpc",
    milestoneId: `m-${mode}`,
    sourceDir: source,
  });
  return { kernel, proposal };
}

describe("C09-08 RPC process failure", () => {
  it("a required child-process crash denies the protected proposal", async () => {
    const { kernel, proposal } = await proposalFor("crash");
    expect(proposal.state).toBe("denied");
    expect(proposal.decisions[0]).toMatchObject({
      decision: { kind: "failure", code: "E_PROTOCOL" },
    });
    expect(kernel.store.getExtension("test.rpc-policy")).toMatchObject({
      state: "failed",
    });
    expect(kernel.host.isActive("test.optional-observation")).toBe(true);
    await kernel.close();
  });

  it("a required child-process timeout denies the protected proposal", async () => {
    const { kernel, proposal } = await proposalFor("timeout");
    expect(proposal.state).toBe("denied");
    expect(proposal.decisions[0]).toMatchObject({
      decision: { kind: "failure", code: "E_TIMEOUT" },
    });
    expect(kernel.host.isActive("test.optional-observation")).toBe(true);
    await kernel.close();
  });
});

describe("C09-13 RPC resource boundary", () => {
  it("an oversize child response is contained and fails closed", async () => {
    const { kernel, proposal } = await proposalFor("oversize");
    expect(proposal.state).toBe("denied");
    expect(proposal.decisions[0]).toMatchObject({
      decision: { kind: "failure", code: "E_BUDGET_EXCEEDED" },
    });
    await kernel.close();
  });
});

describe("C09-04 RPC unsupported host callbacks", () => {
  it("rejects an RPC manifest that requires callback services 0.1 cannot provide", async () => {
    const dir = await tempDir("self-rpc-requires");
    const kernel = rpcKernel(dir);
    const manifest = rpcManifest("allow");
    manifest.requires = ["artifact.snapshot.read.v1"];
    manifest.permissions.required = [
      { capability: "artifact.read", scope: "current-run" },
    ];
    expect(() =>
      kernel.registerProcess({
        manifest,
        command: [process.execPath, fixture],
      }),
    ).toThrow(/callback services are unavailable/);
    await kernel.close();
  });
});
