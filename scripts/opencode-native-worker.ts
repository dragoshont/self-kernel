import { setTimeout } from "node:timers/promises";
import type { ModuleServices } from "@self/kernel";
import { Kernel, KernelError, serveProcessModule } from "@self/kernel";
import { createOpenCodeAdapter } from "@self/module-opencode-adapter";
import type { ToolPolicyRequest } from "@self/contracts";

const [stateDir, fault] = process.argv.slice(2);
if (!stateDir || (fault !== "healthy" && fault !== "timeout" && fault !== "malformed" && fault !== "exit")) {
  throw new Error("expected state directory and recorder mode");
}

const adapter = createOpenCodeAdapter();
const kernel = Kernel.open({ kernelId: "native-policy", stateDir });
let services: ModuleServices;

serveProcessModule({
  manifest: adapter.manifest,
  async init(context) {
    services = context.services;
    kernel.createRun({
      runId: "native-fixture",
      workerKernelId: kernel.kernelId,
      workerIdentity: "native-tool-fixture",
      roles: ["worker"],
    });
    kernel.registerModule(adapter);
    await kernel.activateAll("run.start");
    if (!kernel.host.isActive(adapter.manifest.id)) {
      throw new KernelError("E_NOT_ACTIVE", "native fixture policy did not activate");
    }
  },
  async handle(interfaceId, payload, context) {
    const request = payload as ToolPolicyRequest | null;
    if (interfaceId !== "policy.evaluate.v1" || request?.kind !== "tool" ||
        request.runId !== "native-fixture" || request.action?.actionId !== context.traceId) {
      throw new KernelError("E_INVALID_RESULT", "invalid native fixture policy request");
    }
    if (fault === "exit") process.exit(23);
    if (fault === "timeout") await setTimeout(1_500, undefined, { signal: context.signal });
    if (fault === "malformed") return { actionId: request.action.actionId, decision: { kind: "unknown" } };

    const run = kernel.store.getRun(request.runId);
    if (!run || run.status !== "active") throw new KernelError("E_DENIED", "native fixture run is not active");
    const decision = await kernel.host.invoke(adapter.manifest.id, interfaceId, {
      ...request,
      worker: { kernelId: run.workerKernelId, identity: run.workerIdentity, roles: run.workerRoles },
    } satisfies ToolPolicyRequest, {
      traceId: context.traceId,
      runId: run.runId,
      signal: context.signal,
    });
    services.emit("native.policy.evaluated", { actionId: request.action.actionId, decision });
    return { actionId: request.action.actionId, decision };
  },
  async shutdown() {
    await kernel.close();
  },
});
