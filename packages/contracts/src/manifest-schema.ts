import { INTERFACE_IDS } from "./interfaces.js";
import { CAPABILITY_NAMES } from "./capabilities.js";
import { MANIFEST_VERSION } from "./version.js";

/**
 * JSON Schema for manifestVersion 0.1. This is an experimental schema, not a
 * standard. It validates SHAPE only; the host still checks contract ranges,
 * capability/scope pairs and whether the requested runtime is implemented.
 */
export const manifestSchema = {
  $id: "https://self.local/schemas/extension-manifest-0.1.json",
  title: "self.kernel extension manifest (experimental 0.1)",
  type: "object",
  additionalProperties: false,
  required: [
    "manifestVersion",
    "id",
    "version",
    "classification",
    "contract",
    "runtime",
    "provides",
    "requires",
    "permissions",
    "lifecycle",
    "failure",
    "limits",
    "provenance",
  ],
  properties: {
    manifestVersion: { const: MANIFEST_VERSION },
    id: {
      type: "string",
      pattern: "^[a-z][a-z0-9]*(\\.[a-z0-9][a-z0-9-]*)+$",
      maxLength: 128,
    },
    version: {
      type: "string",
      pattern: "^\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?$",
    },
    description: { type: "string", maxLength: 512 },
    classification: {
      enum: ["authorization", "observation", "service"],
      description:
        "authorization modules can deny or defer; observation modules can never veto",
    },
    priority: { type: "integer", minimum: 0, maximum: 1000 },
    contract: {
      type: "object",
      additionalProperties: false,
      required: ["api", "range", "profile"],
      properties: {
        api: { const: "self.kernel" },
        range: { type: "string", minLength: 1, maxLength: 128 },
        profile: {
          type: "string",
          pattern: "^[a-z0-9][a-z0-9.-]*\\.v\\d+$",
        },
      },
    },
    runtime: {
      oneOf: [
        {
          type: "object",
          additionalProperties: false,
          required: ["kind", "trustClass"],
          properties: {
            kind: { const: "in-process" },
            trustClass: { const: "trusted-native" },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["kind", "protocol", "trustClass", "command"],
          properties: {
            kind: { const: "rpc-process" },
            protocol: { const: "self.extension-rpc.v1" },
            trustClass: { const: "trusted-native" },
            command: {
              type: "array",
              minItems: 1,
              maxItems: 32,
              items: { type: "string", minLength: 1 },
            },
            cwd: { type: "string" },
            env: {
              type: "object",
              additionalProperties: { type: "string" },
            },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["kind", "host", "pinnedRevision", "adapter", "trustClass"],
          properties: {
            kind: { const: "foreign-adapter" },
            host: { type: "string", minLength: 1 },
            pinnedRevision: { type: "string", minLength: 1 },
            adapter: { type: "string", minLength: 1 },
            trustClass: { const: "foreign-adapter" },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["kind", "component", "trustClass"],
          properties: {
            kind: { const: "wasm-component" },
            component: { type: "string", minLength: 1 },
            trustClass: { const: "confined-wasm" },
            runtime: { enum: ["wasmtime", "extism"] },
          },
        },
      ],
    },
    provides: {
      type: "array",
      uniqueItems: true,
      items: { enum: [...INTERFACE_IDS] },
    },
    requires: {
      type: "array",
      uniqueItems: true,
      items: { enum: [...INTERFACE_IDS] },
    },
    permissions: {
      type: "object",
      additionalProperties: false,
      required: ["required", "optional"],
      properties: {
        required: {
          type: "array",
          items: { $ref: "#/$defs/capabilityRequest" },
        },
        optional: {
          type: "array",
          items: { $ref: "#/$defs/capabilityRequest" },
        },
      },
    },
    lifecycle: {
      type: "object",
      additionalProperties: false,
      required: ["activateOn", "reloadDuringRun"],
      properties: {
        activateOn: {
          type: "array",
          uniqueItems: true,
          minItems: 1,
          items: {
            enum: [
              "run.start",
              "milestone.propose",
              "review.request",
              "manual",
            ],
          },
        },
        reloadDuringRun: { const: false },
      },
    },
    failure: {
      type: "object",
      additionalProperties: false,
      required: ["crash", "decisionTimeout"],
      properties: {
        crash: { enum: ["deny", "optional"] },
        decisionTimeout: { enum: ["deny", "optional"] },
        protocolError: { enum: ["deny", "optional"] },
      },
    },
    limits: {
      type: "object",
      additionalProperties: false,
      required: ["decisionTimeoutMs", "maxConcurrentDecisions"],
      properties: {
        decisionTimeoutMs: {
          type: "integer",
          minimum: 1,
          maximum: 600000,
        },
        maxConcurrentDecisions: {
          type: "integer",
          minimum: 1,
          maximum: 64,
        },
        maxRequestBytes: { type: "integer", minimum: 1 },
        maxResponseBytes: { type: "integer", minimum: 1, maximum: 2 * 1024 * 1024 },
        maxMemoryBytes: { type: "integer", minimum: 1 },
      },
    },
    adapter: {
      type: "object",
      additionalProperties: false,
      required: [
        "host",
        "pinnedRevision",
        "supportedSurface",
        "unsupportedSurface",
      ],
      properties: {
        host: { type: "string", minLength: 1 },
        pinnedRevision: { type: "string", minLength: 1 },
        supportedSurface: {
          type: "array",
          uniqueItems: true,
          items: { type: "string", minLength: 1 },
        },
        unsupportedSurface: {
          type: "array",
          uniqueItems: true,
          items: { type: "string", minLength: 1 },
        },
      },
    },
    configurationSchema: { type: "string", minLength: 1 },
    provenance: {
      type: "object",
      additionalProperties: false,
      required: ["license", "sourceRevision", "artifactDigest"],
      properties: {
        license: { type: "string", minLength: 1 },
        sourceRevision: { type: "string", minLength: 1 },
        artifactDigest: { type: "string", minLength: 1 },
      },
    },
  },
  allOf: [
    {
      if: { properties: { runtime: { properties: { kind: { const: "foreign-adapter" } } } } },
      then: { required: ["adapter"] },
    },
  ],
  $defs: {
    capabilityRequest: {
      type: "object",
      additionalProperties: false,
      required: ["capability", "scope"],
      properties: {
        capability: { enum: [...CAPABILITY_NAMES] },
        scope: { type: "string", minLength: 1 },
        optional: { type: "boolean" },
      },
    },
  },
} as const;
