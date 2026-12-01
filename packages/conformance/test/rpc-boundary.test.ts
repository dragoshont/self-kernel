import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { ExtensionManifest } from "@self/contracts";
import { ChildProcessTransport, Kernel, type ToolExecutor } from "@self/kernel";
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

function rpcKernel(dir: string, toolExecutor?: ToolExecutor): Kernel {
  return Kernel.open({
    kernelId: "rpc-worker",
    stateDir: dir,
    toolExecutor,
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

interface RpcFixtureOptions {
  crash?: ExtensionManifest["failure"]["crash"];
  toolExecutor?: ToolExecutor;
}

async function startFixture(mode: string, options: RpcFixtureOptions = {}) {
  const dir = await tempDir("self-rpc");
  const kernel = rpcKernel(dir, options.toolExecutor);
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
  manifest.failure.crash = options.crash ?? manifest.failure.crash;
  kernel.registerProcess({
    manifest,
    command: [process.execPath, fixture],
    env: { SELF_RPC_MODE: mode },
  });
  const activation = await kernel.activateAll("run.start");
  expect(activation.failed).toEqual([]);
  return { kernel, dir };
}

async function proposalFor(mode: string, options?: RpcFixtureOptions) {
  const { kernel, dir } = await startFixture(mode, options);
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

  it.each(["wrong-version", "invalid-result", "invalid-json", "invalid-exit", "partial-exit"])(
    "a malformed child response (%s) cannot authorize",
    async (mode) => {
      let effects = 0;
      const options: RpcFixtureOptions = {
        crash: "optional",
        async toolExecutor(action) {
          effects += 1;
          return { actionId: action.actionId, status: "succeeded" };
        },
      };
      const { kernel, proposal } = await proposalFor(mode, options);
      try {
        expect(proposal.state).toBe("denied");
        expect(proposal.decisions[0]).toMatchObject({ decision: { kind: "failure", code: "E_INVALID_RESULT" } });
      } finally {
        await kernel.close();
      }
      const { kernel: toolKernel } = await startFixture(mode, options);
      try {
        for (const actionId of ["during-protocol-failure", "after-protocol-failure"]) {
          const outcome = await toolKernel.executeTool({
            runId: "run-rpc", action: { actionId, kind: "shell", payload: { command: "echo fixture" } },
          });
          expect(outcome.status).toBe("denied");
        }
        expect(effects).toBe(0);
      } finally {
        await toolKernel.close();
      }
    },
  );

  it.each(["success", "failure"])("reports module shutdown %s on the wire", async (mode) => {
    const entry = fileURLToPath(new URL("./fixtures/process-shutdown.mjs", import.meta.url));
    const child = spawn(process.execPath, [entry, mode], { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => { stdout += chunk; });
    child.stdin.end(`${JSON.stringify({ jsonrpc: "2.0", id: "stop", method: "$/shutdown" })}\n`);
    const [status] = await once(child, "close");
    expect(status).toBe(mode === "success" ? 0 : 1);
    expect(JSON.parse(stdout)).toEqual({
      jsonrpc: "2.0",
      id: "stop",
      ...(mode === "success"
        ? { result: { ok: true, value: null } }
        : { error: { code: "E_PROTOCOL", message: "fixture cleanup failed" } }),
    });
  });

  it("delivers a graceful shutdown before refusing further requests", async () => {
    const events: string[] = [];
    const extensionId = "test.rpc-policy";
    const transport = new ChildProcessTransport({
      command: [process.execPath, fixture],
      extensionId,
      onEvent: (event) => events.push(event),
    });
    try {
      await transport.start({ extensionId, kernel: { kernelId: "shutdown-fixture" }, grants: [] });
      await Promise.all([transport.shutdown(), transport.shutdown()]);
      expect(events).toEqual(["shutdown.received"]);
      await expect(transport.request("policy.evaluate.v1", {}, { timeoutMs: 100 }))
        .rejects.toMatchObject({ code: "E_PROTOCOL" });
    } finally {
      await transport.shutdown();
    }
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

  it("a declared request budget cannot raise the response budget above the transport default", async () => {
    // A manifest declaring a huge maxRequestBytes must not widen the response
    // buffer past the conservative transport default: the 3 MB reply exceeds
    // the default 2 MB but stays below the declared 8 MB request budget.
    const script = [
      "const rl=require('node:readline').createInterface({input:process.stdin});",
      "const send=(v)=>process.stdout.write(JSON.stringify(v)+'\\n');",
      "rl.on('line',(line)=>{let m;try{m=JSON.parse(line)}catch{return}",
      "if(m.method==='$/initialize')",
      "{send({jsonrpc:'2.0',id:m.id,result:{ok:true,value:{extensionId:'test.rpc-policy',",
      "manifestId:'test.rpc-policy',manifestVersion:'0.1.0',ready:true,",
      "provides:['policy.evaluate.v1']}}});return}",
      "if(m.method==='$/shutdown')",
      "{send({jsonrpc:'2.0',id:m.id,result:{ok:true,value:null}});",
      "setTimeout(()=>process.exit(0),5);return}",
      "if(typeof m.id==='string')",
      "{send({jsonrpc:'2.0',id:m.id,result:{ok:true,value:'x'.repeat(3*1024*1024)}})}});",
    ].join("");
    const dir = await tempDir("self-rpc-cap");
    const kernel = rpcKernel(dir);
    kernel.createRun({
      runId: "run-rpc",
      workerKernelId: "rpc-worker",
      workerIdentity: "worker",
      roles: ["worker"],
    });
    const manifest = rpcManifest("allow");
    manifest.runtime.command = [process.execPath, "-e", script];
    manifest.limits = {
      ...manifest.limits,
      decisionTimeoutMs: 2000,
      maxRequestBytes: 8 * 1024 * 1024,
    };
    kernel.registerProcess({ manifest, command: manifest.runtime.command });
    expect((await kernel.activateAll("run.start")).failed).toEqual([]);
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId: "run-rpc",
      milestoneId: "m-cap",
      sourceDir: source,
    });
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
import { spawn } from "node:child_process";
import { once } from "node:events";
