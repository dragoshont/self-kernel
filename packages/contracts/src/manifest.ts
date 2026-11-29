import { Ajv, type ErrorObject } from "ajv";
import semver from "semver";
import { manifestSchema } from "./manifest-schema.js";
import type { CapabilityRequest } from "./capabilities.js";
import { isDeclarativeScope } from "./capabilities.js";
import type { InterfaceId } from "./interfaces.js";
import { INTERFACE_IDS, INTERFACE_REGISTRY } from "./interfaces.js";
import {
  EXTENSION_RPC_PROTOCOL,
  KERNEL_API,
  KERNEL_API_RANGE,
  KERNEL_API_VERSION,
  MILESTONE_POLICY_PROFILE,
} from "./version.js";

export type ModuleClassification = "authorization" | "observation" | "service";
export type TrustClass = "trusted-native" | "foreign-adapter" | "confined-wasm";
export type FailureAction = "deny" | "optional";
export type ActivationTrigger =
  | "run.start"
  | "milestone.propose"
  | "review.request"
  | "manual";

export type RuntimeSpec =
  | { kind: "in-process"; trustClass: "trusted-native" }
  | {
      kind: "rpc-process";
      protocol: typeof EXTENSION_RPC_PROTOCOL;
      trustClass: "trusted-native";
      command: string[];
      cwd?: string;
      env?: Record<string, string>;
    }
  | {
      kind: "foreign-adapter";
      host: string;
      pinnedRevision: string;
      adapter: string;
      trustClass: "foreign-adapter";
    }
  | {
      kind: "wasm-component";
      component: string;
      trustClass: "confined-wasm";
      runtime?: "wasmtime" | "extism";
    };

export interface ExtensionManifest {
  manifestVersion: "0.1";
  id: string;
  version: string;
  description?: string;
  classification: ModuleClassification;
  priority?: number;
  contract: { api: typeof KERNEL_API; range: string; profile: string };
  runtime: RuntimeSpec;
  provides: InterfaceId[];
  requires: InterfaceId[];
  permissions: {
    required: CapabilityRequest[];
    optional: CapabilityRequest[];
  };
  lifecycle: { activateOn: ActivationTrigger[]; reloadDuringRun: false };
  failure: {
    crash: FailureAction;
    decisionTimeout: FailureAction;
    protocolError?: FailureAction;
  };
  limits: {
    decisionTimeoutMs: number;
    maxConcurrentDecisions: number;
    maxRequestBytes?: number;
    maxMemoryBytes?: number;
  };
  adapter?: {
    host: string;
    pinnedRevision: string;
    supportedSurface: string[];
    unsupportedSurface: string[];
  };
  configurationSchema?: string;
  provenance: {
    license: string;
    sourceRevision: string;
    artifactDigest: string;
  };
}

export interface ManifestIssue {
  path: string;
  message: string;
}

export type ManifestValidation =
  | { ok: true; manifest: ExtensionManifest }
  | { ok: false; issues: ManifestIssue[] };

let ajv: Ajv | null = null;
let validateFn: ReturnType<Ajv["compile"]> | null = null;

function validator(): ReturnType<Ajv["compile"]> {
  if (!validateFn) {
    ajv = new Ajv({ allErrors: true, strict: false });
    validateFn = ajv.compile(manifestSchema as object);
  }
  return validateFn;
}

function toIssues(errors: ErrorObject[] | null | undefined): ManifestIssue[] {
  return (errors ?? []).map((error) => ({
    path: error.instancePath || "/",
    message: `${error.message ?? "invalid"}${formatParams(error)}`,
  }));
}

function formatParams(error: ErrorObject): string {
  if (!error.params || Object.keys(error.params).length === 0) return "";
  return ` (${JSON.stringify(error.params)})`;
}

/**
 * Validate manifest shape, then semantic rules the schema cannot express:
 * contract range, interface direction, capability/scope pairs, classification.
 */
export function validateManifest(value: unknown): ManifestValidation {
  const validate = validator();
  if (!validate(value)) {
    return { ok: false, issues: toIssues(validate.errors) };
  }
  const manifest = value as ExtensionManifest;
  const issues: ManifestIssue[] = [];

  if (!semver.satisfies(KERNEL_API_VERSION, manifest.contract.range)) {
    issues.push({
      path: "/contract/range",
      message: `kernel ${KERNEL_API_VERSION} does not satisfy ${manifest.contract.range}`,
    });
  } else if (!semver.subset(manifest.contract.range, KERNEL_API_RANGE)) {
    issues.push({
      path: "/contract/range",
      message: `range ${manifest.contract.range} is broader than supported ${KERNEL_API_RANGE}`,
    });
  }

  if (manifest.contract.profile !== MILESTONE_POLICY_PROFILE) {
    issues.push({
      path: "/contract/profile",
      message: `profile ${manifest.contract.profile} is not supported`,
    });
  }

  for (const id of manifest.provides) {
    if (INTERFACE_REGISTRY[id].direction !== "extension") {
      issues.push({
        path: "/provides",
        message: `${id} is host-provided and cannot be claimed by an extension`,
      });
    }
  }
  for (const id of manifest.requires) {
    if (INTERFACE_REGISTRY[id].direction !== "host") {
      issues.push({
        path: "/requires",
        message: `${id} is extension-provided and cannot be required from the host`,
      });
    }
  }
  for (const id of manifest.provides) {
    if (manifest.requires.includes(id)) {
      issues.push({
        path: "/provides",
        message: `${id} cannot be both provided and required`,
      });
    }
  }

  const allRequests = [
    ...manifest.permissions.required,
    ...manifest.permissions.optional,
  ];
  for (const request of allRequests) {
    if (!isDeclarativeScope(request.capability, request.scope)) {
      issues.push({
        path: "/permissions",
        message: `scope "${request.scope}" is not valid for capability "${request.capability}"`,
      });
    }
  }

  if (manifest.limits.maxMemoryBytes !== undefined) {
    issues.push({
      path: "/limits/maxMemoryBytes",
      message: "memory accounting is not implemented in contract 0.1",
    });
  }

  if (manifest.classification === "observation") {
    for (const id of manifest.provides) {
      if (id === "policy.evaluate.v1") {
        issues.push({
          path: "/classification",
          message: "observation modules cannot provide policy.evaluate.v1",
        });
      }
    }
  }

  if (manifest.runtime.kind === "foreign-adapter") {
    if (!manifest.adapter) {
      issues.push({
        path: "/adapter",
        message: "foreign-adapter runtime requires an adapter profile",
      });
    } else if (
      manifest.adapter.host !== manifest.runtime.host ||
      manifest.adapter.pinnedRevision !== manifest.runtime.pinnedRevision
    ) {
      issues.push({
        path: "/adapter",
        message: "adapter profile must match runtime host and pinnedRevision",
      });
    }
  }

  if (issues.length > 0) return { ok: false, issues };
  return { ok: true, manifest };
}

export function parseManifest(value: unknown): ExtensionManifest {
  const result = validateManifest(value);
  if (!result.ok) {
    const error = new Error(
      `invalid manifest: ${result.issues
        .map((issue) => `${issue.path} ${issue.message}`)
        .join("; ")}`,
    );
    (error as Error & { issues?: ManifestIssue[] }).issues = result.issues;
    throw error;
  }
  return result.manifest;
}

export function isInterfaceProvidedByExtension(id: string): boolean {
  return (
    INTERFACE_IDS.includes(id as InterfaceId) &&
    INTERFACE_REGISTRY[id as InterfaceId].direction === "extension"
  );
}
