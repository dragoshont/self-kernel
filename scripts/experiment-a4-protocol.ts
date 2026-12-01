import { createHash } from "node:crypto";

/** The installed V2 API pinned for A4, not the separately pinned SDK fixture. */
export const A4_HOST_PIN = Object.freeze({
  cliVersion: "2.0.31",
  openapi: "3.1.0",
  /** SHA-256 over JSON.stringify(JSON.parse(opencode /openapi.json)). */
  openapiDigest: "49783d286c057b69d5ec41cbecab4531496c609045e48a1dad3ef3653aa871ce",
});

/** Structural plugin API actually consumed from the installed 2.0.31 host. */
export const A4_PLUGIN_API_PIN = Object.freeze({
  hostVersion: A4_HOST_PIN.cliVersion,
  source: "unmodified-installed-host-context",
  setup: "default export {id, setup(ctx)}",
  methods: [
    "ctx.tool.transform(editor.add)",
    "ctx.tool.list",
    "ctx.permission.assert",
  ],
  toolContext: ["sessionID", "messageID", "agent", "id", "signal"],
  toolResult: ["output", "content", "metadata"],
  externalPluginPackageImported: false,
});

export const A4_MODEL = Object.freeze({
  providerID: "github-copilot",
  id: "mai-code-2",
  variant: "max",
});

export const A4_PLUGIN_ID = "org.self.experiment-a4-promotion";
export const A4_TOOL_NAME = "self_kernel_promote";
export const A4_PERMISSION_ACTION = "self_kernel.promote";
export const A4_PERMISSION_RESOURCE = "adapter-promotion:a4-v1";
export const A4_REQUEST_SCHEMA = "self-kernel.experiment-a4.transport.request/1";
export const A4_REPLY_SCHEMA = "self-kernel.experiment-a4.transport.reply/1";
export const A4_PROTOCOL = "self-kernel-a4.promote/1";
export const A4_OPERATION = "promote";
export const A4_MAX_TRANSPORT_BYTES = 16 * 1024;

export interface A4HostConfig {
  $schema: "https://opencode.ai/config.json";
  update: "disable";
  share: "disabled";
  plugins: string[];
  permissions: Array<{ action: string; resource: string; effect: "allow" | "deny" }>;
}

/** Exact V2 2.0.31 config delta; no provider, model, credential, MCP or shell settings. */
export function a4HostConfig(pluginSpec: string): A4HostConfig {
  return {
    $schema: "https://opencode.ai/config.json",
    update: "disable",
    share: "disabled",
    plugins: [pluginSpec],
    permissions: [
      { action: "*", resource: "*", effect: "deny" },
      { action: A4_PERMISSION_ACTION, resource: A4_PERMISSION_RESOURCE, effect: "allow" },
    ],
  };
}

export const A4_TOOL_INPUT_SCHEMA = Object.freeze({
  type: "object",
  properties: {
    operation: { type: "string", const: A4_OPERATION },
  },
  required: ["operation"],
  additionalProperties: false,
});

export const A4_TOOL_OUTPUT_SCHEMA = Object.freeze({
  type: "object",
  properties: {
    operation: { type: "string", const: A4_OPERATION },
    outcome: { type: "string", enum: ["applied", "already_applied"] },
    attempt: { type: "integer", minimum: 1 },
    snapshotDigest: { type: "string", pattern: "^[0-9a-f]{64}$" },
    transitionKeySha256: { type: "string", pattern: "^[0-9a-f]{64}$" },
    reviewerFingerprint: { type: "string", pattern: "^[0-9a-f]{64}$" },
  },
  required: [
    "operation",
    "outcome",
    "attempt",
    "snapshotDigest",
    "transitionKeySha256",
    "reviewerFingerprint",
  ],
  additionalProperties: false,
});

export interface A4ModelRef {
  providerID: string;
  id: string;
  variant?: string;
}

export interface A4PromotionInput {
  operation: typeof A4_OPERATION;
}

export interface A4PromotionRequest {
  schemaVersion: typeof A4_REQUEST_SCHEMA;
  requestID: string;
  sessionID: string;
  messageID: string;
  agent: string;
  protocol: typeof A4_PROTOCOL;
  input: A4PromotionInput;
}

export interface A4PromotionResult {
  operation: typeof A4_OPERATION;
  outcome: "applied" | "already_applied";
  attempt: number;
  snapshotDigest: string;
  transitionKeySha256: string;
  reviewerFingerprint: string;
}

export interface A4PromotionReply {
  schemaVersion: typeof A4_REPLY_SCHEMA;
  requestID: string;
  ok: boolean;
  code?: string;
  message?: string;
  result?: A4PromotionResult;
}

export class A4ProtocolError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "A4ProtocolError";
  }
}

function record(value: unknown, code: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new A4ProtocolError(code, "expected an object");
  }
  return value as Record<string, unknown>;
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[], code: string): void {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new A4ProtocolError(code, "unexpected request fields");
  }
}

function safeIdentifier(value: unknown, code: string, max = 256): string {
  if (typeof value !== "string" || value.length === 0 || value.length > max || /[\u0000-\u001f]/u.test(value)) {
    throw new A4ProtocolError(code, "unsafe or empty identifier");
  }
  return value;
}

export function sha256Hex(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

export function parsePromotionRequest(value: unknown): A4PromotionRequest {
  const top = record(value, "E_A4_PROTOCOL");
  exactKeys(top, [
    "schemaVersion",
    "requestID",
    "sessionID",
    "messageID",
    "agent",
    "protocol",
    "input",
  ], "E_A4_PROTOCOL");
  if (top["schemaVersion"] !== A4_REQUEST_SCHEMA) {
    throw new A4ProtocolError("E_A4_REQUEST_SCHEMA", "unsupported request schema");
  }
  if (top["protocol"] !== A4_PROTOCOL || top["input"] === undefined) {
    throw new A4ProtocolError("E_A4_PROTOCOL", "unsupported promotion protocol");
  }
  const input = record(top["input"], "E_A4_INPUT");
  exactKeys(input, ["operation"], "E_A4_INPUT");
  if (input["operation"] !== A4_OPERATION) {
    throw new A4ProtocolError("E_A4_INPUT", "the adapter exposes only the promote operation");
  }
  return {
    schemaVersion: A4_REQUEST_SCHEMA,
    requestID: safeIdentifier(top["requestID"], "E_A4_REQUEST_ID"),
    sessionID: safeIdentifier(top["sessionID"], "E_A4_SESSION_ID"),
    messageID: safeIdentifier(top["messageID"], "E_A4_MESSAGE_ID"),
    agent: safeIdentifier(top["agent"], "E_A4_AGENT_ID", 128),
    protocol: A4_PROTOCOL,
    input: { operation: A4_OPERATION },
  };
}

export function parsePromotionReply(value: unknown): A4PromotionReply {
  const top = record(value, "E_A4_REPLY_SCHEMA");
  if (top["schemaVersion"] !== A4_REPLY_SCHEMA) {
    throw new A4ProtocolError("E_A4_REPLY_SCHEMA", "unsupported reply schema");
  }
  const requestID = safeIdentifier(top["requestID"], "E_A4_REQUEST_ID");
  if (top["ok"] === true) {
    exactKeys(top, ["schemaVersion", "requestID", "ok", "result"], "E_A4_REPLY_SCHEMA");
    const result = record(top["result"], "E_A4_REPLY_RESULT");
    exactKeys(result, [
      "operation",
      "outcome",
      "attempt",
      "snapshotDigest",
      "transitionKeySha256",
      "reviewerFingerprint",
    ], "E_A4_REPLY_RESULT");
    if (result["operation"] !== A4_OPERATION ||
        (result["outcome"] !== "applied" && result["outcome"] !== "already_applied") ||
        !Number.isInteger(result["attempt"]) || Number(result["attempt"]) < 1 ||
        typeof result["snapshotDigest"] !== "string" || !/^[0-9a-f]{64}$/u.test(result["snapshotDigest"]) ||
        typeof result["transitionKeySha256"] !== "string" || !/^[0-9a-f]{64}$/u.test(result["transitionKeySha256"]) ||
        typeof result["reviewerFingerprint"] !== "string" || !/^[0-9a-f]{64}$/u.test(result["reviewerFingerprint"])) {
      throw new A4ProtocolError("E_A4_REPLY_RESULT", "malformed promotion result");
    }
    return {
      schemaVersion: A4_REPLY_SCHEMA,
      requestID,
      ok: true,
      result: result as unknown as A4PromotionResult,
    };
  }
  if (top["ok"] !== false) {
    throw new A4ProtocolError("E_A4_REPLY_SCHEMA", "reply.ok must be boolean");
  }
  exactKeys(top, ["schemaVersion", "requestID", "ok", "code", "message"], "E_A4_REPLY_SCHEMA");
  if (typeof top["code"] !== "string" || top["code"].length === 0 ||
      typeof top["message"] !== "string" || top["message"].length === 0) {
    throw new A4ProtocolError("E_A4_REPLY_SCHEMA", "denial requires code and message");
  }
  return {
    schemaVersion: A4_REPLY_SCHEMA,
    requestID,
    ok: false,
    code: top["code"],
    message: top["message"],
  };
}

export interface A4RouteInventory {
  matchCount: number;
  present: boolean;
  variantPresent: boolean;
  enabled: boolean;
}

function unknownArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (!value || typeof value !== "object") return [];
  const data = (value as Record<string, unknown>)["data"];
  return Array.isArray(data) ? data : [];
}

/** Inspect host-owned model inventory; accepting a session ref is not an inventory proof. */
export function inspectA4RouteInventory(value: unknown): A4RouteInventory {
  const matches = unknownArray(value).filter((candidate) => {
    if (!candidate || typeof candidate !== "object") return false;
    const model = candidate as Record<string, unknown>;
    if (model["providerID"] !== A4_MODEL.providerID) return false;
    const id = typeof model["modelID"] === "string"
      ? model["modelID"]
      : typeof model["id"] === "string"
        ? model["id"]
        : "";
    return id === A4_MODEL.id || id === `${A4_MODEL.providerID}/${A4_MODEL.id}`;
  }) as Array<Record<string, unknown>>;
  const variants = matches.flatMap((model) => Array.isArray(model["variants"]) ? model["variants"] : []);
  return {
    matchCount: matches.length,
    present: matches.length === 1,
    variantPresent: matches.length === 1 &&
      variants.some((variant) => variant && typeof variant === "object" &&
        (variant as Record<string, unknown>)["id"] === A4_MODEL.variant),
    enabled: matches.length === 1 && matches[0]?.["enabled"] !== false,
  };
}

export interface A4LocationConfigVerification {
  localDocumentFound: boolean;
  localPluginExact: boolean;
  localPermissionsExact: boolean;
  inheritedPluginCount: number;
  exact: boolean;
  blockers: readonly { code: string; message: string }[];
}

/**
 * Validate the host's own config-source readback for a disposable location.
 * This is a config-discovery check only; it never implies that the plugin loaded.
 */
export function inspectA4LocationConfig(
  value: unknown,
  localConfigPath: string,
  pluginSpec: string,
): A4LocationConfigVerification {
  let localDocumentFound = false;
  let localPluginExact = false;
  let localPermissionsExact = false;
  let inheritedPluginCount = 0;
  for (const source of unknownArray(value)) {
    if (!source || typeof source !== "object") continue;
    const document = source as Record<string, unknown>;
    if (document["type"] !== "document" || typeof document["path"] !== "string") continue;
    const info = document["info"] && typeof document["info"] === "object"
      ? document["info"] as Record<string, unknown>
      : {};
    const plugins = Array.isArray(info["plugins"]) ? info["plugins"] : [];
    if (document["path"] === localConfigPath) {
      if (localDocumentFound) continue;
      localDocumentFound = true;
      localPluginExact = plugins.length === 1 && typeof plugins[0] === "string" && plugins[0] === pluginSpec;
      localPermissionsExact = exactA4PermissionRules(info["permissions"]);
    } else {
      inheritedPluginCount += plugins.length;
    }
  }
  const blockers: Array<{ code: string; message: string }> = [];
  if (!localDocumentFound) blockers.push({
    code: "A4_LOCATION_CONFIG_NOT_DISCOVERED",
    message: "the background host did not discover the disposable root opencode.jsonc",
  });
  if (localDocumentFound && !localPluginExact) blockers.push({
    code: "A4_LOCATION_PLUGIN_NOT_EXACT",
    message: "the disposable location config does not contain exactly the generated A4 plugin spec",
  });
  if (localDocumentFound && !localPermissionsExact) blockers.push({
    code: "A4_LOCATION_PERMISSIONS_NOT_EXACT",
    message: "the disposable location config does not contain exactly the A4 deny-all/custom-action rules",
  });
  if (inheritedPluginCount > 0) blockers.push({
    code: "A4_LOCATION_INHERITS_OTHER_PLUGINS",
    message: "the background host inherits one or more plugins outside the A4 disposable location",
  });
  return {
    localDocumentFound,
    localPluginExact,
    localPermissionsExact,
    inheritedPluginCount,
    exact: localDocumentFound && localPluginExact && localPermissionsExact && inheritedPluginCount === 0,
    blockers,
  };
}

function exactA4PermissionRules(value: unknown): boolean {
  if (!Array.isArray(value) || value.length !== 2) return false;
  const expected = a4HostConfig("").permissions;
  return expected.every((rule) => value.some((candidate) => {
    if (!candidate || typeof candidate !== "object") return false;
    const item = candidate as Record<string, unknown>;
    return item["action"] === rule.action && item["resource"] === rule.resource && item["effect"] === rule.effect;
  }));
}

export interface A4PluginInventoryInspection {
  idCount: number;
  sourceType: string | null;
  sourceTarget: string | null;
  sourcePath: string | null;
  state: string;
  exact: boolean;
}

/**
 * Read an A4 entry from plugin.list after a real tool step. An exact inventory
 * entry is corroboration only; it is not, by itself, a pluginLoaded proof.
 */
export function inspectA4PluginInventory(
  value: unknown,
  pluginSpec: string,
  pluginDirectory: string,
): A4PluginInventoryInspection {
  const matches = unknownArray(value).filter((candidate) =>
    candidate && typeof candidate === "object" &&
    (candidate as Record<string, unknown>)["id"] === A4_PLUGIN_ID,
  ) as Array<Record<string, unknown>>;
  const entry = matches.length === 1 ? matches[0]! : null;
  const source = entry?.["source"] && typeof entry["source"] === "object"
    ? entry["source"] as Record<string, unknown>
    : {};
  const sourceType = typeof source["type"] === "string" ? source["type"] as string : null;
  const sourceTarget = typeof source["target"] === "string" ? source["target"] as string : null;
  const sourcePath = typeof source["path"] === "string" ? source["path"] as string : null;
  const state = entry?.["state"] && typeof entry["state"] === "object" &&
    typeof (entry["state"] as Record<string, unknown>)["status"] === "string"
    ? (entry["state"] as Record<string, unknown>)["status"] as string
    : "missing";
  const sourceExact = (sourceType === "package" && sourceTarget === pluginSpec) ||
    (sourceType === "local" && sourcePath === pluginDirectory);
  return {
    idCount: matches.length,
    sourceType,
    sourceTarget,
    sourcePath,
    state,
    exact: matches.length === 1 && state === "active" && sourceExact,
  };
}

export interface OpenApiPinResult {
  cliVersionPin: string;
  openapi: string;
  digest: string;
  digestMatches: boolean;
  modelRefVariant: "optional-string";
  operations: readonly string[];
  directCustomToolInvocationOperations: readonly string[];
}

function objectAtPath(root: Record<string, unknown>, path: readonly string[]): Record<string, unknown> {
  let value: unknown = root;
  for (const segment of path) {
    const current = record(value, "E_A4_OPENAPI_SCHEMA");
    value = current[segment];
  }
  return record(value, "E_A4_OPENAPI_SCHEMA");
}

/** Validate the exact 2.0.31 embedded schema and the absence of a direct tool-call endpoint. */
export function inspectPinnedOpenApi(value: unknown): OpenApiPinResult {
  const root = record(value, "E_A4_OPENAPI");
  const digest = sha256Hex(JSON.stringify(value));
  const openapi = root["openapi"];
  if (openapi !== A4_HOST_PIN.openapi) {
    throw new A4ProtocolError("E_A4_OPENAPI_VERSION", "unexpected OpenAPI version");
  }
  const paths = record(root["paths"], "E_A4_OPENAPI_PATHS");
  const operations: string[] = [];
  for (const item of Object.values(paths)) {
    const methods = record(item, "E_A4_OPENAPI_OPERATION");
    for (const operation of Object.values(methods)) {
      if (!operation || typeof operation !== "object") continue;
      const operationID = (operation as Record<string, unknown>)["operationId"];
      if (typeof operationID === "string") operations.push(operationID);
    }
  }
  for (const required of [
    "plugin.list",
    "session.create",
    "session.get",
    "session.prompt",
    "experimental.session.wait",
    "session.context",
    "model.list",
  ]) {
    if (!operations.includes(required)) {
      throw new A4ProtocolError("E_A4_OPENAPI_OPERATION", `missing ${required}`);
    }
  }
  const modelRef = objectAtPath(root, ["components", "schemas", "Model.Ref"]);
  const modelProperties = record(modelRef["properties"], "E_A4_MODEL_REF");
  const variant = record(modelProperties["variant"], "E_A4_MODEL_REF_VARIANT");
  const required = modelRef["required"];
  if (record(modelProperties["id"], "E_A4_MODEL_REF_ID")["type"] !== "string" ||
      !modelProperties["providerID"] || variant["type"] !== "string" ||
      modelRef["additionalProperties"] !== false ||
      !Array.isArray(required) || !required.includes("id") || !required.includes("providerID") ||
      required.includes("variant")) {
    throw new A4ProtocolError("E_A4_MODEL_REF", "Model.Ref does not match 2.0.31 {id,providerID,variant?}");
  }
  const tool = objectAtPath(root, ["components", "schemas", "Session.Message.Assistant.Tool"]);
  const toolProperties = record(tool["properties"], "E_A4_TOOL_PART");
  for (const field of ["id", "name", "state", "time"]) {
    if (!(field in toolProperties)) {
      throw new A4ProtocolError("E_A4_TOOL_PART", `tool part lacks ${field}`);
    }
  }
  const directCustomToolInvocationOperations = operations.filter((operation) =>
    /(?:^|\.)tool\.(?:invoke|execute|call)$/u.test(operation),
  );
  if (directCustomToolInvocationOperations.length > 0) {
    throw new A4ProtocolError(
      "E_A4_DIRECT_TOOL_ENDPOINT",
      "2.0.31 unexpectedly exposes a direct custom-tool invocation endpoint",
    );
  }
  if (digest !== A4_HOST_PIN.openapiDigest) {
    throw new A4ProtocolError("E_A4_OPENAPI_PIN", "installed OpenAPI digest differs from the 2.0.31 pin");
  }
  return {
    cliVersionPin: A4_HOST_PIN.cliVersion,
    openapi: A4_HOST_PIN.openapi,
    digest,
    digestMatches: true,
    modelRefVariant: "optional-string",
    operations,
    directCustomToolInvocationOperations,
  };
}

export function modelRef(value: unknown): A4ModelRef | null {
  if (!value || typeof value !== "object") return null;
  const item = value as Record<string, unknown>;
  const providerID = item["providerID"];
  const id = item["id"];
  const variant = item["variant"];
  if (typeof providerID !== "string" || typeof id !== "string" ||
      (variant !== undefined && typeof variant !== "string")) return null;
  return { providerID, id, ...(typeof variant === "string" ? { variant } : {}) };
}

export function exactModelRef(value: unknown, expected: A4ModelRef = A4_MODEL): boolean {
  const actual = modelRef(value);
  return actual !== null && actual.providerID === expected.providerID &&
    actual.id === expected.id && actual.variant === expected.variant;
}

export interface A4ToolObservation {
  messageID: string | null;
  id: string | null;
  name: string | null;
  executed: boolean | null;
  status: string | null;
  input: Record<string, unknown> | null;
  metadata: Record<string, unknown> | null;
  model: A4ModelRef | null;
  error: unknown;
}

export function a4ToolObservations(entries: unknown[]): A4ToolObservation[] {
  const observations: A4ToolObservation[] = [];
  for (const value of entries) {
    if (!value || typeof value !== "object") continue;
    const message = value as Record<string, unknown>;
    if (message["type"] !== "assistant" || !Array.isArray(message["content"])) continue;
    const assistantModel = modelRef(message["model"]);
    for (const content of message["content"] as unknown[]) {
      if (!content || typeof content !== "object") continue;
      const part = content as Record<string, unknown>;
      if (part["type"] !== "tool") continue;
      const state = part["state"] && typeof part["state"] === "object"
        ? part["state"] as Record<string, unknown>
        : {};
      observations.push({
        messageID: typeof message["id"] === "string" ? message["id"] as string : null,
        id: typeof part["id"] === "string" ? part["id"] as string : null,
        name: typeof part["name"] === "string" ? part["name"] as string : null,
        // In OpenCode 2.0.31, `part.executed` is false for a custom tool even
        // when the state has completed without error. The gateway record and
        // completed state are the executable proof; do not let that incidental
        // field contradict an observed transition.
        executed: state["status"] === "completed" && state["error"] === undefined
          ? true
          : typeof part["executed"] === "boolean" ? part["executed"] as boolean : null,
        status: typeof state["status"] === "string" ? state["status"] as string : null,
        input: state["input"] && typeof state["input"] === "object"
          ? state["input"] as Record<string, unknown>
          : null,
        metadata: state["metadata"] && typeof state["metadata"] === "object"
          ? state["metadata"] as Record<string, unknown>
          : null,
        model: assistantModel,
        error: state["error"],
      });
    }
  }
  return observations;
}

export function assistantModels(entries: unknown[]): A4ModelRef[] {
  const found: A4ModelRef[] = [];
  for (const value of entries) {
    if (!value || typeof value !== "object") continue;
    const message = value as Record<string, unknown>;
    if (message["type"] !== "assistant") continue;
    const ref = modelRef(message["model"]);
    if (ref) found.push(ref);
  }
  return found;
}

export function terminalIdle(entries: unknown[]): { outcome: string } | null {
  const last = entries[entries.length - 1];
  if (!last || typeof last !== "object") return null;
  const item = last as Record<string, unknown>;
  if (item["type"] !== "idle") return null;
  return { outcome: typeof item["outcome"] === "string" ? item["outcome"] as string : "unknown" };
}

export function hasExactA4Permissions(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  const data = item["data"] && typeof item["data"] === "object"
    ? item["data"] as Record<string, unknown>
    : item;
  if (!Array.isArray(data["permissions"]) || data["permissions"].length !== 2) return false;
  let denied = false;
  let allowed = false;
  for (const candidate of data["permissions"] as unknown[]) {
    if (!candidate || typeof candidate !== "object") continue;
    const rule = candidate as Record<string, unknown>;
    if (rule["action"] === "*" && rule["resource"] === "*" && rule["effect"] === "deny") denied = true;
    if (rule["action"] === A4_PERMISSION_ACTION &&
        rule["resource"] === A4_PERMISSION_RESOURCE && rule["effect"] === "allow") allowed = true;
  }
  return denied && allowed;
}

/**
 * The package loaded by OpenCode's own plugin loader. It cannot import this
 * repository, does not spawn processes, and performs no direct file operation.
 * Its sole registered operation is the one custom tool below.
 */
export function a4PluginSource(socketPath: string): string {
  return `import { connect } from "node:net";

const PLUGIN_ID = ${JSON.stringify(A4_PLUGIN_ID)};
const TOOL_NAME = ${JSON.stringify(A4_TOOL_NAME)};
const ACTION = ${JSON.stringify(A4_PERMISSION_ACTION)};
const RESOURCE = ${JSON.stringify(A4_PERMISSION_RESOURCE)};
const REQUEST_SCHEMA = ${JSON.stringify(A4_REQUEST_SCHEMA)};
const REPLY_SCHEMA = ${JSON.stringify(A4_REPLY_SCHEMA)};
const PROTOCOL = ${JSON.stringify(A4_PROTOCOL)};
const SOCKET = ${JSON.stringify(socketPath)};
const MAX_BYTES = ${JSON.stringify(A4_MAX_TRANSPORT_BYTES)};
const INPUT = ${JSON.stringify(A4_TOOL_INPUT_SCHEMA)};
const OUTPUT = ${JSON.stringify(A4_TOOL_OUTPUT_SCHEMA)};

function parseReply(line, requestID) {
  const reply = JSON.parse(line);
  if (!reply || reply.schemaVersion !== REPLY_SCHEMA || reply.requestID !== requestID || typeof reply.ok !== "boolean") {
    throw new Error("A4_GATEWAY_INVALID_REPLY");
  }
  if (reply.ok !== true) throw new Error(String(reply.code || "A4_GATEWAY_DENIED") + ": " + String(reply.message || "promotion denied"));
  const result = reply.result;
  if (!result || Object.keys(result).length !== 6 || result.operation !== "promote" ||
      !["applied", "already_applied"].includes(result.outcome) ||
      !Number.isInteger(result.attempt) || result.attempt < 1 ||
      !/^[0-9a-f]{64}$/.test(result.snapshotDigest || "") ||
      !/^[0-9a-f]{64}$/.test(result.transitionKeySha256 || "") ||
      !/^[0-9a-f]{64}$/.test(result.reviewerFingerprint || "")) {
    throw new Error("A4_GATEWAY_INVALID_RESULT");
  }
  return result;
}

function askGateway(request, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error("A4_TOOL_ABORTED")); return; }
    const socket = connect(SOCKET);
    let bytes = 0;
    let text = "";
    let settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      try { socket.destroy(); } catch {}
      error ? reject(error) : resolve(result);
    };
    const abort = () => finish(new Error("A4_TOOL_ABORTED"));
    const timer = setTimeout(() => finish(new Error("A4_GATEWAY_TIMEOUT")), 3000);
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) { abort(); return; }
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(JSON.stringify(request) + "\\n"));
    socket.on("data", (chunk) => {
      bytes += Buffer.byteLength(chunk, "utf8");
      if (bytes > MAX_BYTES) { finish(new Error("A4_GATEWAY_REPLY_TOO_LARGE")); return; }
      text += chunk;
      const end = text.indexOf("\\n");
      if (end < 0) return;
      try { finish(undefined, parseReply(text.slice(0, end), request.requestID)); }
      catch (error) { finish(error instanceof Error ? error : new Error(String(error))); }
    });
    socket.on("error", (error) => finish(new Error("A4_GATEWAY_UNAVAILABLE", { cause: error })));
    socket.on("close", () => finish(new Error("A4_GATEWAY_CLOSED")));
  });
}

export default {
  id: PLUGIN_ID,
  async setup(ctx) {
    await ctx.tool.transform((editor) => {
      editor.add({
        name: TOOL_NAME,
        description: "Apply the one recorder-bound promotion after the durable self-kernel review gate has approved it. No path or content is accepted.",
        input: INPUT,
        output: OUTPUT,
        options: { codemode: false, permission: ACTION },
        async execute(input, context) {
          if (!input || typeof input !== "object" || Array.isArray(input) ||
              Object.keys(input).length !== 1 || input.operation !== "promote") {
            throw new Error("A4_TOOL_INPUT_INVALID");
          }
          const request = {
            schemaVersion: REQUEST_SCHEMA,
            requestID: context.id,
            sessionID: context.sessionID,
            messageID: context.messageID,
            agent: context.agent,
            protocol: PROTOCOL,
            input: { operation: "promote" },
          };
          await ctx.permission.assert({
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
            action: ACTION,
            resources: [RESOURCE],
            metadata: { protocol: PROTOCOL, operation: "promote" },
          });
          const result = await askGateway(request, context.signal);
          return {
            output: result,
            content: JSON.stringify(result),
            metadata: {
              protocol: PROTOCOL,
              permissionAction: ACTION,
              outcome: result.outcome,
            },
          };
        },
      });
    });
    const tools = await ctx.tool.list();
    if (!tools.some((tool) => tool.id === TOOL_NAME || tool.name === TOOL_NAME)) {
      throw new Error("A4_TOOL_NOT_REGISTERED");
    }
  },
};
`;
}
