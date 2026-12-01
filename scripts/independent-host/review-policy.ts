import { randomUUID } from "node:crypto";
import { digestOf, type CapabilityGrant, type ExtensionManifest, type MilestonePolicyRequest } from "@self/contracts";
import { createReviewPolicyModule, type ReviewPolicyConfig } from "@self/module-review-policy";
import type { PublisherPolicy } from "./host.js";

/**
 * Compatibility shim for ONLY the consumed surface of the unchanged extension's
 * public entry point. contracts does not export its in-process init/call ABI.
 *
 * The structural assertion is intentional and documented, not a claim that this
 * is a general KernelModule implementation. init reads grants; handle reads
 * signal and the public policy input; shutdown takes no arguments. No reference
 * host, gate, store, capability broker or ReviewPort is imported/called here.
 *
 * WARNING: the extension itself imports KernelError from @self/kernel. Node ESM
 * therefore loads the kernel barrel's transitive modules. See dependency-probe.
 */
interface ConsumedModule {
  manifest: ExtensionManifest;
  init(context: { grants: CapabilityGrant[] }): Promise<void>;
  handle(interfaceId: string, input: MilestonePolicyRequest, context: {
    extensionId: string;
    interfaceId: "policy.evaluate.v1";
    requestId: string;
    traceId: string;
    runId: string;
    deadlineMs: number;
    signal: AbortSignal;
  }): Promise<unknown>;
  shutdown(): Promise<void>;
}

export function unchangedReviewPolicy(config: ReviewPolicyConfig = {}): PublisherPolicy {
  const capturedConfig = structuredClone(config);
  const module = createReviewPolicyModule(capturedConfig) as unknown as ConsumedModule;
  const manifest = structuredClone(module.manifest);
  return {
    manifest,
    binding: digestOf({ shim: "unchanged-review-policy-consumed-abi.v1", manifest, config: capturedConfig }),
    init: async (grants) => module.init({ grants: structuredClone(grants) }),
    evaluate: async (input, signal, deadlineMs) => module.handle("policy.evaluate.v1", input, {
      extensionId: manifest.id,
      interfaceId: "policy.evaluate.v1",
      requestId: randomUUID(),
      traceId: randomUUID(),
      runId: input.runId,
      deadlineMs,
      signal,
    }),
    shutdown: async () => module.shutdown(),
  };
}
