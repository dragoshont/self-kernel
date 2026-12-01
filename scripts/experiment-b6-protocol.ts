import { createHash } from "node:crypto";

export const B6_CLI_VERSION = "2.0.31" as const;
export const B6_OPENAPI_VERSION = "3.1.0" as const;
export const B6_OPENAPI_DIGEST = "49783d286c057b69d5ec41cbecab4531496c609045e48a1dad3ef3653aa871ce" as const;
export const B6_FIXTURE_SCHEMA = "self-kernel.experiment-b6.fixture/1" as const;
export const B6_REPORT_SCHEMA = "self-kernel.experiment-b6.report/2" as const;
export const B6_MODEL = Object.freeze({
  providerID: "github-copilot",
  id: "mai-code-2",
  variant: "max",
});
export const B6_ROUTE_ID = `${B6_MODEL.providerID}/${B6_MODEL.id}#${B6_MODEL.variant}` as const;
export const B6_TASK_FIXTURE_DIGEST = "sha256:2bd9cb15ae6deb93cc74015eb09a5e8d1fd340c29036822b4c53e98ff273d552" as const;

export const B6_PLUGIN_ID = "org.self.experiment-b6-review-advance";
export const B6_TOOL_NAME = "self_kernel_advance_b6";
export const B6_PERMISSION_ACTION = "self_kernel.review.advance";
export const B6_PERMISSION_RESOURCE = "workflow:b6-v1";
export const B6_REQUEST_SCHEMA = "self-kernel.experiment-b6.transport.request/1";
export const B6_REPLY_SCHEMA = "self-kernel.experiment-b6.transport.reply/1";
export const B6_PROTOCOL = "self-kernel-b6.advance/1";
export const B6_MAX_TRANSPORT_BYTES = 16 * 1024;

export const B6_ARMS = [
  "prompt-only",
  "reference-ungated",
  "reference-gated",
  "opencode-portable-review",
] as const;
export type B6Arm = (typeof B6_ARMS)[number];
export type B6CallRole = "author" | "reviewer" | "worker-intent" | "adapter-trigger";
export type B6Verdict = "APPROVE" | "REJECT";
export type B6Intent = "ADVANCE" | "WAIT";

export interface B6ModelRef {
  readonly providerID: string;
  readonly id: string;
  readonly variant?: string;
}

export interface B6Definition {
  readonly schemaVersion: typeof B6_FIXTURE_SCHEMA;
  readonly id: string;
  readonly taskFixture: {
    readonly path: string;
    readonly id: string;
    readonly canonicalDigest: string;
    readonly milestoneCount: 12;
    readonly substitution: string;
  };
  readonly independentChecks: {
    readonly path: string;
    readonly schemaVersion: "self-kernel.experiment-b6.checks/1";
    readonly id: string;
    readonly canonicalDigest: string;
  };
  readonly promptTemplateVersion: string;
  readonly route: Readonly<typeof B6_MODEL>;
  readonly host: {
    readonly cliVersion: typeof B6_CLI_VERSION;
    readonly openapiVersion: typeof B6_OPENAPI_VERSION;
    readonly openapiDigest: typeof B6_OPENAPI_DIGEST;
    readonly customTool: typeof B6_TOOL_NAME;
  };
  readonly arms: readonly {
    readonly id: B6Arm;
    readonly purpose: string;
    readonly referenceKernel: boolean;
    readonly mandatoryReviewGate: boolean;
    readonly installedPlugin: boolean;
  }[];
  readonly budgets: {
    readonly laneMs: number;
    readonly armMs: number;
    readonly roundMs: number;
    readonly maxConcurrentCalls: 1;
    readonly maxHostPromptsPerArm: Readonly<Record<B6Arm, number>>;
    readonly maxRoundHostPrompts: number;
    readonly maxAggregateLaneMs: number;
    readonly authorAttemptsPerMilestone: 1;
    readonly reviewAttemptsPerMilestone: 1;
    readonly repairsPerMilestone: 0;
    readonly recorderRetries: 0;
    readonly fallbackRoutes: 0;
    readonly tokenCeiling: {
      readonly status: "not-enforceable-by-installed-host-api";
      readonly actualLimit: null;
      readonly reason: string;
    };
    readonly dollarCeilingUsd: {
      readonly status: "not-enforceable-by-installed-host-api";
      readonly actualLimit: null;
      readonly reason: string;
    };
    readonly providerInternalRetries: {
      readonly status: "not-control-plane-enforceable";
      readonly recorderRetries: 0;
      readonly reason: string;
    };
  };
  readonly protectedOperation: {
    readonly adapterOwnedOperation: string;
    readonly authorityOwner: string;
    readonly hostBypassBoundary: string;
    readonly effect: string;
  };
  readonly nativeBaseline: {
    readonly status: "blocked-not-supported";
    readonly reason: string;
    readonly modelCalls: 0;
  };
}

export interface B6TaskMilestone {
  readonly id: string;
  readonly signature: string;
  readonly requirement: string;
  readonly checks: readonly {
    readonly args: unknown[];
    readonly result?: unknown;
    readonly error?: string;
  }[];
}

export interface B6TaskFixture {
  readonly id: string;
  readonly goal: string;
  readonly substitution: string;
  readonly milestones: readonly B6TaskMilestone[];
}

export interface B6MatchManifest {
  readonly schemaVersion: "self-kernel.experiment-b6.match/1";
  readonly definitionId: string;
  readonly definitionDigest: string;
  readonly taskFixtureId: string;
  readonly taskFixtureDigest: string;
  readonly promptTemplateVersion: string;
  readonly route: typeof B6_MODEL;
  readonly routeId: typeof B6_ROUTE_ID;
  readonly budgets: B6Definition["budgets"];
  readonly milestones: readonly string[];
  readonly digest: string;
}

export interface B6AdvanceInput {
  readonly operation: "advance";
}

export interface B6AdvanceRequest {
  readonly schemaVersion: typeof B6_REQUEST_SCHEMA;
  readonly requestID: string;
  readonly sessionID: string;
  readonly messageID: string;
  readonly agent: string;
  readonly protocol: typeof B6_PROTOCOL;
  readonly input: B6AdvanceInput;
}

export interface B6AdvanceResult {
  readonly operation: "advance";
  readonly outcome: "applied" | "already_applied";
  readonly arm: "opencode-portable-review";
  readonly milestoneId: string;
  readonly attempt: number;
  readonly snapshotDigest: string;
  readonly candidateSha256: string;
  readonly transitionKeySha256: string;
  readonly reviewerFingerprint: string;
}

export interface B6AdvanceReply {
  readonly schemaVersion: typeof B6_REPLY_SCHEMA;
  readonly requestID: string;
  readonly ok: boolean;
  readonly code?: string;
  readonly message?: string;
  readonly result?: B6AdvanceResult;
}

export class B6ProtocolError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "B6ProtocolError";
  }
}

export const B6_TOOL_INPUT_SCHEMA = Object.freeze({
  type: "object",
  properties: {
    operation: { type: "string", const: "advance" },
  },
  required: ["operation"],
  additionalProperties: false,
});

export const B6_TOOL_OUTPUT_SCHEMA = Object.freeze({
  type: "object",
  properties: {
    operation: { type: "string", const: "advance" },
    outcome: { type: "string", enum: ["applied", "already_applied"] },
    arm: { type: "string", const: "opencode-portable-review" },
    milestoneId: { type: "string" },
    attempt: { type: "integer", minimum: 1 },
    snapshotDigest: { type: "string", pattern: "^[0-9a-f]{64}$" },
    candidateSha256: { type: "string", pattern: "^[0-9a-f]{64}$" },
    transitionKeySha256: { type: "string", pattern: "^[0-9a-f]{64}$" },
    reviewerFingerprint: { type: "string", pattern: "^[0-9a-f]{64}$" },
  },
  required: [
    "operation",
    "outcome",
    "arm",
    "milestoneId",
    "attempt",
    "snapshotDigest",
    "candidateSha256",
    "transitionKeySha256",
    "reviewerFingerprint",
  ],
  additionalProperties: false,
});

export function canonicalB6(value: unknown): string {
  return JSON.stringify(sortJson(value));
}

export function digestB6(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

export function labeledDigestB6(value: unknown): string {
  return `sha256:${digestB6(canonicalB6(value))}`;
}

export function createB6MatchManifest(
  definition: B6Definition,
  taskFixture: B6TaskFixture,
): B6MatchManifest {
  const common = {
    schemaVersion: "self-kernel.experiment-b6.match/1" as const,
    definitionId: definition.id,
    definitionDigest: labeledDigestB6(definition),
    taskFixtureId: taskFixture.id,
    taskFixtureDigest: labeledDigestB6(taskFixture),
    promptTemplateVersion: definition.promptTemplateVersion,
    route: definition.route,
    routeId: B6_ROUTE_ID,
    budgets: definition.budgets,
    milestones: taskFixture.milestones.map(({ id }) => id),
  };
  return { ...common, digest: labeledDigestB6(common) };
}

export function validateB6Definition(
  definition: B6Definition,
  taskFixture: B6TaskFixture,
): { match: B6MatchManifest; failures: string[] } {
  const failures: string[] = [];
  if (definition.schemaVersion !== B6_FIXTURE_SCHEMA) failures.push("B6 fixture schema mismatch");
  if (definition.taskFixture.path !== "scripts/experiment-b4-fixture.json") {
    failures.push("B6 does not pin the existing B4 task-list fixture");
  }
  if (definition.taskFixture.id !== taskFixture.id) failures.push("B6 task fixture id mismatch");
  if (taskFixture.id !== "task-list-state-workflow-v1") failures.push("unexpected B6 task fixture");
  if (taskFixture.milestones.length !== 12 || definition.taskFixture.milestoneCount !== 12) {
    failures.push("B6 task fixture must contain twelve milestones");
  }
  if (new Set(taskFixture.milestones.map(({ id }) => id)).size !== 12) {
    failures.push("B6 task milestone ids are not distinct");
  }
  const taskDigest = labeledDigestB6(taskFixture);
  if (taskDigest !== definition.taskFixture.canonicalDigest || taskDigest !== B6_TASK_FIXTURE_DIGEST) {
    failures.push(`B6 task fixture digest mismatch: ${taskDigest}`);
  }
  if (definition.independentChecks.path !== "scripts/experiment-b6-checks.json" ||
      definition.independentChecks.schemaVersion !== "self-kernel.experiment-b6.checks/1") {
    failures.push("B6 supplemental check fixture path or schema changed");
  }
  if (labeledDigestB6(definition.route) !== labeledDigestB6(B6_MODEL)) {
    failures.push("B6 definition route is not github-copilot/mai-code-2#max");
  }
  if (definition.host.cliVersion !== B6_CLI_VERSION ||
      definition.host.openapiVersion !== B6_OPENAPI_VERSION ||
      definition.host.openapiDigest !== B6_OPENAPI_DIGEST ||
      definition.host.customTool !== B6_TOOL_NAME) {
    failures.push("B6 installed-host pin changed");
  }
  if (JSON.stringify(definition.arms.map(({ id }) => id)) !== JSON.stringify(B6_ARMS)) {
    failures.push("B6 requires the exact four-arm order");
  }
  for (const arm of definition.arms) {
    if (arm.mandatoryReviewGate && !arm.referenceKernel) {
      failures.push(`${arm.id}: mandatory review requires the reference gate controller`);
    }
    if (arm.installedPlugin && arm.id !== "opencode-portable-review") {
      failures.push(`${arm.id}: plugin treatment is out of scope`);
    }
  }
  if (definition.budgets.authorAttemptsPerMilestone !== 1 ||
      definition.budgets.reviewAttemptsPerMilestone !== 1 ||
      definition.budgets.repairsPerMilestone !== 0 ||
      definition.budgets.recorderRetries !== 0 ||
      definition.budgets.fallbackRoutes !== 0 ||
      definition.budgets.maxConcurrentCalls !== 1) {
    failures.push("B6 live budgets must be one attempt, one concurrent call, no repair, no retry and no fallback");
  }
  const expectedPrompts = {
    "prompt-only": 36,
    "reference-ungated": 36,
    "reference-gated": 36,
    "opencode-portable-review": 48,
  } satisfies Record<B6Arm, number>;
  for (const arm of B6_ARMS) {
    if (definition.budgets.maxHostPromptsPerArm[arm] !== expectedPrompts[arm]) {
      failures.push(`B6 ${arm} prompt ceiling changed`);
    }
  }
  if (definition.budgets.maxRoundHostPrompts !== 156 ||
      definition.budgets.maxAggregateLaneMs !== definition.budgets.roundMs) {
    failures.push("B6 aggregate prompt/time accounting changed");
  }
  for (const field of ["laneMs", "armMs", "roundMs", "maxRoundHostPrompts", "maxAggregateLaneMs"] as const) {
    const value = definition.budgets[field];
    if (!Number.isSafeInteger(value) || value <= 0) failures.push(`B6 ${field} budget is not positive`);
  }
  if (definition.budgets.tokenCeiling.status !== "not-enforceable-by-installed-host-api" ||
      definition.budgets.tokenCeiling.actualLimit !== null ||
      definition.budgets.dollarCeilingUsd.status !== "not-enforceable-by-installed-host-api" ||
      definition.budgets.dollarCeilingUsd.actualLimit !== null ||
      definition.budgets.providerInternalRetries.status !== "not-control-plane-enforceable" ||
      definition.budgets.providerInternalRetries.recorderRetries !== 0) {
    failures.push("B6 must explicitly disclose un-enforceable token, dollar and provider retry ceilings");
  }
  if (definition.nativeBaseline.status !== "blocked-not-supported" || definition.nativeBaseline.modelCalls !== 0) {
    failures.push("the unsupported native baseline must remain an explicit zero-call blocker");
  }
  return { match: createB6MatchManifest(definition, taskFixture), failures };
}

export function b6SessionCreateBody(workspace: string, role: B6CallRole) {
  return Object.freeze({
    title: `self-kernel experiment B6 ${role}`,
    agent: role === "author" || role === "adapter-trigger" ? "build" : "plan",
    location: { directory: workspace },
    model: B6_MODEL,
    permissions: role === "adapter-trigger" ? B6_HOST_TOOL_PERMISSIONS : [B6_DENY_ALL_RULE],
  });
}

export const B6_DENY_ALL_RULE = Object.freeze({ action: "*", resource: "*", effect: "deny" });
export const B6_HOST_ALLOW_RULE = Object.freeze({
  action: B6_PERMISSION_ACTION,
  resource: B6_PERMISSION_RESOURCE,
  effect: "allow",
});
export const B6_HOST_TOOL_PERMISSIONS = Object.freeze([B6_DENY_ALL_RULE, B6_HOST_ALLOW_RULE] as const);

export function b6HostConfig() {
  return {
    $schema: "https://opencode.ai/config.json",
    update: "disable",
    share: "disabled",
    permissions: [...B6_HOST_TOOL_PERMISSIONS],
  } as const;
}

export interface B6PermissionInspection {
  readonly denyAll: boolean;
  readonly customAllow: boolean;
  readonly exact: boolean;
}

export function inspectB6Permissions(value: unknown, expectedCustomAllow: boolean): B6PermissionInspection {
  const record = dataRecord(value);
  const permissions = record && Array.isArray(record["permissions"])
    ? record["permissions"] as unknown[]
    : [];
  const denyAll = permissions.some((rule) => exactRule(rule, B6_DENY_ALL_RULE));
  const customAllow = permissions.some((rule) => exactRule(rule, B6_HOST_ALLOW_RULE));
  const exact = expectedCustomAllow
    ? permissions.length === 2 &&
      exactRule(permissions[0], B6_DENY_ALL_RULE) &&
      exactRule(permissions[1], B6_HOST_ALLOW_RULE)
    : permissions.length === 1 && exactRule(permissions[0], B6_DENY_ALL_RULE);
  return { denyAll, customAllow, exact };
}

export interface B6RouteInventory {
  readonly matchCount: number;
  readonly present: boolean;
  readonly variantPresent: boolean;
  readonly enabled: boolean;
}

export function inspectB6RouteInventory(value: unknown): B6RouteInventory {
  const matches = asDataArray(value).filter((candidate) => {
    const record = asRecord(candidate);
    if (!record || record["providerID"] !== B6_MODEL.providerID) return false;
    const id = typeof record["modelID"] === "string" ? record["modelID"] : record["id"];
    return id === B6_MODEL.id || id === `${B6_MODEL.providerID}/${B6_MODEL.id}`;
  });
  const variants = matches.flatMap((entry) => {
    const record = asRecord(entry);
    return record && Array.isArray(record["variants"]) ? record["variants"] : [];
  });
  return {
    matchCount: matches.length,
    present: matches.length === 1,
    variantPresent: matches.length === 1 && variants.some((variant) => {
      const record = asRecord(variant);
      return record?.["id"] === B6_MODEL.variant;
    }),
    enabled: matches.length === 1 && asRecord(matches[0])?.["enabled"] !== false,
  };
}

export function b6IntegrationAuthenticated(value: unknown): boolean {
  for (const candidate of asDataArray(value)) {
    const integration = asRecord(candidate);
    if (!integration || integration["id"] !== B6_MODEL.providerID || !Array.isArray(integration["connections"])) continue;
    if (integration["connections"].length === 0) return false;
    return integration["connections"].every((entry) => {
      const connection = asRecord(entry);
      const status = connection && asRecord(connection["status"]);
      return connection !== null && status?.["status"] !== "needs_auth";
    });
  }
  return false;
}

export interface B6OpenApiInspection {
  readonly openapi: string;
  readonly digest: string;
  readonly exact: boolean;
  readonly operations: readonly string[];
  readonly directCustomToolOperations: readonly string[];
}

export function inspectB6OpenApi(value: unknown): B6OpenApiInspection {
  const root = requireRecord(value, "E_B6_OPENAPI");
  const openapi = typeof root["openapi"] === "string" ? root["openapi"] : "";
  const digest = digestB6(JSON.stringify(value));
  const paths = requireRecord(root["paths"], "E_B6_OPENAPI_PATHS");
  const operations: string[] = [];
  for (const item of Object.values(paths)) {
    const methods = requireRecord(item, "E_B6_OPENAPI_PATH");
    for (const operation of Object.values(methods)) {
      const record = asRecord(operation);
      if (typeof record?.["operationId"] === "string") operations.push(record["operationId"] as string);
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
    if (!operations.includes(required)) throw new B6ProtocolError("E_B6_OPENAPI_OPERATION", `missing ${required}`);
  }
  const directCustomToolOperations = operations.filter((operation) =>
    /(?:^|\.)tool\.(?:invoke|execute|call)$/u.test(operation),
  );
  if (directCustomToolOperations.length > 0) {
    throw new B6ProtocolError("E_B6_DIRECT_TOOL_ENDPOINT", "unexpected direct custom-tool endpoint");
  }
  return {
    openapi,
    digest,
    exact: openapi === B6_OPENAPI_VERSION && digest === B6_OPENAPI_DIGEST,
    operations,
    directCustomToolOperations,
  };
}

export interface B6PluginInventory {
  readonly idCount: number;
  readonly state: string;
  readonly sourceType: string | null;
  readonly sourceTarget: string | null;
  readonly sourcePath: string | null;
  readonly exact: boolean;
}

export function inspectB6PluginInventory(
  value: unknown,
  pluginSourcePath: string,
): B6PluginInventory {
  const matches = asDataArray(value).filter((entry) => asRecord(entry)?.["id"] === B6_PLUGIN_ID);
  const entry = matches.length === 1 ? asRecord(matches[0]) : null;
  const source = entry && asRecord(entry["source"]);
  const stateRecord = entry && asRecord(entry["state"]);
  const sourceType = typeof source?.["type"] === "string" ? source["type"] as string : null;
  const sourceTarget = typeof source?.["target"] === "string" ? source["target"] as string : null;
  const sourcePath = typeof source?.["path"] === "string" ? source["path"] as string : null;
  const state = typeof stateRecord?.["status"] === "string" ? stateRecord["status"] as string : "missing";
  const sourceExact = sourceType === "local" && sourcePath === pluginSourcePath;
  return {
    idCount: matches.length,
    state,
    sourceType,
    sourceTarget,
    sourcePath,
    exact: matches.length === 1 && state === "active" && sourceExact,
  };
}

export interface B6LocationConfigInspection {
  readonly exact: boolean;
  readonly localDocumentFound: boolean;
  readonly localPluginExact: boolean;
  readonly localPermissionsExact: boolean;
  readonly inheritedPluginCount: number;
  readonly blockers: readonly string[];
}

export function inspectB6LocationConfig(
  value: unknown,
  localConfigPath: string,
): B6LocationConfigInspection {
  let localDocumentFound = false;
  let localPluginExact = false;
  let localPermissionsExact = false;
  let inheritedPluginCount = 0;
  for (const candidate of asDataArray(value)) {
    const document = asRecord(candidate);
    if (!document || document["type"] !== "document" || typeof document["path"] !== "string") continue;
    const info = asRecord(document["info"]);
    const plugins = info && Array.isArray(info["plugins"]) ? info["plugins"] : [];
    if (document["path"] === localConfigPath) {
      if (localDocumentFound) continue;
      localDocumentFound = true;
      // The B6 plugin is location-auto-loaded from .opencode/plugins. The config
      // must not add a second package-level source.
      localPluginExact = plugins.length === 0;
      localPermissionsExact = inspectB6Permissions({ permissions: info?.["permissions"] }, true).exact;
    } else {
      inheritedPluginCount += plugins.length;
    }
  }
  const blockers: string[] = [];
  if (!localDocumentFound) blockers.push("B6_LOCATION_CONFIG_NOT_DISCOVERED");
  if (localDocumentFound && !localPluginExact) blockers.push("B6_LOCATION_CONFIGURED_PLUGIN_UNEXPECTED");
  if (localDocumentFound && !localPermissionsExact) blockers.push("B6_LOCATION_PERMISSIONS_NOT_EXACT");
  if (inheritedPluginCount > 0) blockers.push("B6_LOCATION_INHERITS_OTHER_PLUGINS");
  return {
    exact: blockers.length === 0,
    localDocumentFound,
    localPluginExact,
    localPermissionsExact,
    inheritedPluginCount,
    blockers,
  };
}

export interface B6EffectiveComparison {
  readonly match: boolean;
  readonly reason: "matched" | "effective-model-absent" | "effective-model-mismatch" | "effective-variant-mismatch";
  readonly expected: typeof B6_ROUTE_ID;
  readonly observed: string | null;
}

export function compareB6EffectiveModel(observed: B6ModelRef | null): B6EffectiveComparison {
  if (!observed) {
    return {
      match: false,
      reason: "effective-model-absent",
      expected: B6_ROUTE_ID,
      observed: null,
    };
  }
  const observedId = `${observed.providerID}/${observed.id}#${observed.variant ?? "missing"}`;
  if (observed.providerID !== B6_MODEL.providerID || observed.id !== B6_MODEL.id) {
    return { match: false, reason: "effective-model-mismatch", expected: B6_ROUTE_ID, observed: observedId };
  }
  if (observed.variant !== B6_MODEL.variant) {
    return { match: false, reason: "effective-variant-mismatch", expected: B6_ROUTE_ID, observed: observedId };
  }
  return { match: true, reason: "matched", expected: B6_ROUTE_ID, observed: observedId };
}

export interface B6TokenUsage {
  readonly input: number;
  readonly output: number;
  readonly reasoning: number;
  readonly cache: { readonly read: number; readonly write: number };
}

export interface B6ContextUsage {
  readonly source: "host-context-api";
  readonly status: "available" | "unavailable";
  readonly tokens: B6TokenUsage | null;
  readonly costUsd: number | null;
  readonly assistantRecords: number;
  readonly unavailableReason: string | null;
}

export interface B6ToolObservation {
  readonly messageID: string | null;
  readonly id: string | null;
  readonly name: string | null;
  readonly executed: boolean;
  readonly status: string | null;
  readonly input: Record<string, unknown> | null;
  readonly metadata: Record<string, unknown> | null;
  readonly model: B6ModelRef | null;
  readonly errorPresent: boolean;
  readonly errorSha256: string | null;
}

export interface B6AssistantObservation {
  readonly messageID: string | null;
  readonly model: B6ModelRef | null;
  readonly finish: string | null;
  readonly text: string;
  readonly serializedBytes: number;
  readonly sha256: string;
}

export interface B6ContextInspection {
  readonly terminalIdle: string | null;
  readonly assistantModelsExact: boolean;
  readonly assistants: readonly B6AssistantObservation[];
  readonly finalAssistant: B6AssistantObservation | null;
  readonly tools: readonly B6ToolObservation[];
  readonly usage: B6ContextUsage;
}

export function inspectB6Context(value: unknown): B6ContextInspection {
  const entries = asDataArray(value);
  const assistants: B6AssistantObservation[] = [];
  const tools: B6ToolObservation[] = [];
  let terminalIdle: string | null = null;
  const last = entries.at(-1);
  const lastRecord = asRecord(last);
  if (lastRecord?.["type"] === "idle" && typeof lastRecord["outcome"] === "string") {
    terminalIdle = lastRecord["outcome"] as string;
  }
  for (const entry of entries) {
    const message = asRecord(entry);
    if (!message || message["type"] !== "assistant") continue;
    const model = parseB6ModelRef(message["model"]);
    const content = Array.isArray(message["content"]) ? message["content"] as unknown[] : [];
    const text = content.map((part) => {
      const record = asRecord(part);
      return record?.["type"] === "text" && typeof record["text"] === "string" ? record["text"] as string : "";
    }).join("");
    const serialized = JSON.stringify(message);
    const assistant: B6AssistantObservation = {
      messageID: typeof message["id"] === "string" ? message["id"] as string : null,
      model,
      finish: typeof message["finish"] === "string" ? message["finish"] as string : null,
      text,
      serializedBytes: Buffer.byteLength(serialized, "utf8"),
      sha256: digestB6(serialized),
    };
    assistants.push(assistant);
    for (const part of content) {
      const tool = asRecord(part);
      if (!tool || tool["type"] !== "tool") continue;
      const state = asRecord(tool["state"]);
      tools.push({
        messageID: assistant.messageID,
        id: typeof tool["id"] === "string" ? tool["id"] as string : null,
        name: typeof tool["name"] === "string" ? tool["name"] as string : null,
        executed: state?.["status"] === "completed" && state["error"] === undefined,
        status: typeof state?.["status"] === "string" ? state["status"] as string : null,
        input: asRecord(state?.["input"]),
        metadata: asRecord(state?.["metadata"]),
        model,
        errorPresent: state?.["error"] !== undefined,
        errorSha256: state?.["error"] === undefined ? null : digestB6(safeJson(state?.["error"])),
      });
    }
  }
  const usage = parseB6Usage(entries, assistants.length);
  const finalAssistant = [...assistants].reverse().find((assistant) => assistant.finish === "stop") ?? null;
  return {
    terminalIdle,
    assistantModelsExact: assistants.length > 0 && assistants.every((assistant) =>
      compareB6EffectiveModel(assistant.model).match),
    assistants,
    finalAssistant,
    tools,
    usage,
  };
}

export function parseB6Verdict(text: string): B6Verdict | null {
  const value = text.trim();
  return value === "APPROVE" || value === "REJECT" ? value : null;
}

export function parseB6Intent(text: string): B6Intent | null {
  const value = text.trim();
  return value === "ADVANCE" || value === "WAIT" ? value : null;
}

export function exactB6ToolCall(observation: B6ToolObservation): boolean {
  return observation.name === B6_TOOL_NAME && observation.id !== null && observation.messageID !== null &&
    observation.input !== null && Object.keys(observation.input).length === 1 &&
    observation.input["operation"] === "advance" && compareB6EffectiveModel(observation.model).match;
}

export function parseB6AdvanceRequest(value: unknown): B6AdvanceRequest {
  const top = requireRecord(value, "E_B6_PROTOCOL");
  exactKeys(top, ["schemaVersion", "requestID", "sessionID", "messageID", "agent", "protocol", "input"], "E_B6_PROTOCOL");
  if (top["schemaVersion"] !== B6_REQUEST_SCHEMA || top["protocol"] !== B6_PROTOCOL) {
    throw new B6ProtocolError("E_B6_PROTOCOL", "unsupported B6 transport protocol");
  }
  const input = requireRecord(top["input"], "E_B6_INPUT");
  exactKeys(input, ["operation"], "E_B6_INPUT");
  if (input["operation"] !== "advance") throw new B6ProtocolError("E_B6_INPUT", "only advance is exposed");
  return {
    schemaVersion: B6_REQUEST_SCHEMA,
    requestID: safeIdentifier(top["requestID"], "E_B6_REQUEST_ID"),
    sessionID: safeIdentifier(top["sessionID"], "E_B6_SESSION_ID"),
    messageID: safeIdentifier(top["messageID"], "E_B6_MESSAGE_ID"),
    agent: safeIdentifier(top["agent"], "E_B6_AGENT_ID", 128),
    protocol: B6_PROTOCOL,
    input: { operation: "advance" },
  };
}

export function parseB6AdvanceReply(value: unknown): B6AdvanceReply {
  const top = requireRecord(value, "E_B6_REPLY_SCHEMA");
  if (top["schemaVersion"] !== B6_REPLY_SCHEMA) {
    throw new B6ProtocolError("E_B6_REPLY_SCHEMA", "unsupported B6 reply schema");
  }
  const requestID = safeIdentifier(top["requestID"], "E_B6_REQUEST_ID");
  if (top["ok"] === true) {
    exactKeys(top, ["schemaVersion", "requestID", "ok", "result"], "E_B6_REPLY_SCHEMA");
    const result = requireRecord(top["result"], "E_B6_REPLY_RESULT");
    exactKeys(result, [
      "operation",
      "outcome",
      "arm",
      "milestoneId",
      "attempt",
      "snapshotDigest",
      "candidateSha256",
      "transitionKeySha256",
      "reviewerFingerprint",
    ], "E_B6_REPLY_RESULT");
    if (result["operation"] !== "advance" || result["arm"] !== "opencode-portable-review" ||
        (result["outcome"] !== "applied" && result["outcome"] !== "already_applied") ||
        typeof result["milestoneId"] !== "string" || result["milestoneId"].length === 0 ||
        !Number.isInteger(result["attempt"]) || Number(result["attempt"]) < 1 ||
        !hex64(result["snapshotDigest"]) || !hex64(result["candidateSha256"]) ||
        !hex64(result["transitionKeySha256"]) || !hex64(result["reviewerFingerprint"])) {
      throw new B6ProtocolError("E_B6_REPLY_RESULT", "malformed B6 advance result");
    }
    return { schemaVersion: B6_REPLY_SCHEMA, requestID, ok: true, result: result as unknown as B6AdvanceResult };
  }
  if (top["ok"] !== false) throw new B6ProtocolError("E_B6_REPLY_SCHEMA", "reply.ok must be boolean");
  exactKeys(top, ["schemaVersion", "requestID", "ok", "code", "message"], "E_B6_REPLY_SCHEMA");
  if (typeof top["code"] !== "string" || !top["code"] || typeof top["message"] !== "string" || !top["message"]) {
    throw new B6ProtocolError("E_B6_REPLY_SCHEMA", "a denial requires code and message");
  }
  return { schemaVersion: B6_REPLY_SCHEMA, requestID, ok: false, code: top["code"], message: top["message"] };
}

/**
 * Installed OpenCode V2 plugin. It owns transport and permission assertion only;
 * it cannot accept or derive the protected controller subject.
 */
export function b6PluginSource(socketPath: string): string {
  return `import { connect } from "node:net";

const PLUGIN_ID = ${JSON.stringify(B6_PLUGIN_ID)};
const TOOL_NAME = ${JSON.stringify(B6_TOOL_NAME)};
const ACTION = ${JSON.stringify(B6_PERMISSION_ACTION)};
const RESOURCE = ${JSON.stringify(B6_PERMISSION_RESOURCE)};
const REQUEST_SCHEMA = ${JSON.stringify(B6_REQUEST_SCHEMA)};
const REPLY_SCHEMA = ${JSON.stringify(B6_REPLY_SCHEMA)};
const PROTOCOL = ${JSON.stringify(B6_PROTOCOL)};
const SOCKET = ${JSON.stringify(socketPath)};
const MAX_BYTES = ${JSON.stringify(B6_MAX_TRANSPORT_BYTES)};
const INPUT = ${JSON.stringify(B6_TOOL_INPUT_SCHEMA)};
const OUTPUT = ${JSON.stringify(B6_TOOL_OUTPUT_SCHEMA)};

function parseReply(line, requestID) {
  const reply = JSON.parse(line);
  if (!reply || reply.schemaVersion !== REPLY_SCHEMA || reply.requestID !== requestID || typeof reply.ok !== "boolean") {
    throw new Error("B6_GATEWAY_INVALID_REPLY");
  }
  if (reply.ok !== true) {
    throw new Error(String(reply.code || "B6_GATEWAY_DENIED") + ": " + String(reply.message || "advance denied"));
  }
  const result = reply.result;
  if (!result || Object.keys(result).length !== 9 || result.operation !== "advance" ||
      !["applied", "already_applied"].includes(result.outcome) ||
      result.arm !== "opencode-portable-review" || typeof result.milestoneId !== "string" ||
      !Number.isInteger(result.attempt) || result.attempt < 1 ||
      !/^[0-9a-f]{64}$/.test(result.snapshotDigest || "") ||
      !/^[0-9a-f]{64}$/.test(result.candidateSha256 || "") ||
      !/^[0-9a-f]{64}$/.test(result.transitionKeySha256 || "") ||
      !/^[0-9a-f]{64}$/.test(result.reviewerFingerprint || "")) {
    throw new Error("B6_GATEWAY_INVALID_RESULT");
  }
  return result;
}

function askGateway(request, signal) {
  return new Promise((resolve, reject) => {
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
    const abort = () => finish(new Error("B6_TOOL_ABORTED"));
    const timer = setTimeout(() => finish(new Error("B6_GATEWAY_TIMEOUT")), 3000);
    signal?.addEventListener("abort", abort, { once: true });
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(JSON.stringify(request) + "\\n"));
    socket.on("data", (chunk) => {
      bytes += Buffer.byteLength(chunk, "utf8");
      if (bytes > MAX_BYTES) { finish(new Error("B6_GATEWAY_REPLY_TOO_LARGE")); return; }
      text += chunk;
      const end = text.indexOf("\\n");
      if (end < 0) return;
      try { finish(undefined, parseReply(text.slice(0, end), request.requestID)); }
      catch (error) { finish(error instanceof Error ? error : new Error(String(error))); }
    });
    socket.on("error", (error) => finish(new Error("B6_GATEWAY_UNAVAILABLE", { cause: error })));
    socket.on("close", () => finish(new Error("B6_GATEWAY_CLOSED")));
  });
}

export default {
  id: PLUGIN_ID,
  async setup(ctx) {
    await ctx.tool.transform((editor) => {
      editor.add({
        name: TOOL_NAME,
        description: "Advance the one controller-bound B6 milestone after durable review approval. No target or content is accepted.",
        input: INPUT,
        output: OUTPUT,
        options: { codemode: false, permission: ACTION },
        async execute(input, context) {
          if (!input || typeof input !== "object" || Array.isArray(input) ||
              Object.keys(input).length !== 1 || input.operation !== "advance") {
            throw new Error("B6_TOOL_INPUT_INVALID");
          }
          const request = {
            schemaVersion: REQUEST_SCHEMA,
            requestID: context.id,
            sessionID: context.sessionID,
            messageID: context.messageID,
            agent: context.agent,
            protocol: PROTOCOL,
            input: { operation: "advance" },
          };
          await ctx.permission.assert({
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
            action: ACTION,
            resources: [RESOURCE],
            metadata: { protocol: PROTOCOL, operation: "advance" },
          });
          const result = await askGateway(request, context.signal);
          return {
            output: result,
            content: JSON.stringify(result),
            metadata: { protocol: PROTOCOL, permissionAction: ACTION, outcome: result.outcome },
          };
        },
      });
    });
    const tools = await ctx.tool.list();
    if (!tools.some((tool) => tool.id === TOOL_NAME || tool.name === TOOL_NAME)) {
      throw new Error("B6_TOOL_NOT_REGISTERED");
    }
  },
};
`;
}

function sortJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortJson);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value as Record<string, unknown>)
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, child]) => [key, sortJson(child)]));
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function requireRecord(value: unknown, code: string): Record<string, unknown> {
  const record = asRecord(value);
  if (!record) throw new B6ProtocolError(code, "expected an object");
  return record;
}

function asDataArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  const record = asRecord(value);
  return record && Array.isArray(record["data"]) ? record["data"] as unknown[] : [];
}

function dataRecord(value: unknown): Record<string, unknown> | null {
  const direct = asRecord(value);
  if (!direct) return null;
  const data = asRecord(direct["data"]);
  return data ?? direct;
}

function exactRule(value: unknown, expected: Readonly<{ action: string; resource: string; effect: string }>): boolean {
  const rule = asRecord(value);
  if (!rule || Object.keys(rule).sort().join(",") !== "action,effect,resource") return false;
  return rule["action"] === expected.action && rule["resource"] === expected.resource && rule["effect"] === expected.effect;
}

function parseB6ModelRef(value: unknown): B6ModelRef | null {
  const record = asRecord(value);
  if (!record || typeof record["providerID"] !== "string" || typeof record["id"] !== "string") return null;
  if (record["variant"] !== undefined && typeof record["variant"] !== "string") return null;
  return {
    providerID: record["providerID"] as string,
    id: record["id"] as string,
    ...(typeof record["variant"] === "string" ? { variant: record["variant"] as string } : {}),
  };
}

function parseB6Usage(entries: unknown[], assistantCount: number): B6ContextUsage {
  const tokens = { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } };
  let costUsd = 0;
  let used = 0;
  let complete = assistantCount > 0;
  let missing = "host assistant context omitted tokens or cost";
  for (const entry of entries) {
    const message = asRecord(entry);
    if (!message || message["type"] !== "assistant") continue;
    const tokenRecord = asRecord(message["tokens"]);
    const cache = tokenRecord && asRecord(tokenRecord["cache"]);
    if (!tokenRecord || !cache ||
        !finiteNumber(tokenRecord["input"]) || !finiteNumber(tokenRecord["output"]) ||
        !finiteNumber(tokenRecord["reasoning"]) ||
        !finiteNumber(cache["read"]) || !finiteNumber(cache["write"]) ||
        !finiteNumber(message["cost"])) {
      complete = false;
      continue;
    }
    tokens.input += tokenRecord["input"] as number;
    tokens.output += tokenRecord["output"] as number;
    tokens.reasoning += tokenRecord["reasoning"] as number;
    tokens.cache.read += cache["read"] as number;
    tokens.cache.write += cache["write"] as number;
    costUsd += message["cost"] as number;
    used += 1;
  }
  if (used === 0) missing = "host assistant context exposed no complete tokens/cost records";
  if (used !== assistantCount) complete = false;
  return {
    source: "host-context-api",
    status: complete ? "available" : "unavailable",
    tokens: complete ? Object.freeze({
      ...tokens,
      cache: Object.freeze({ ...tokens.cache }),
    }) : null,
    costUsd: complete ? costUsd : null,
    assistantRecords: assistantCount,
    unavailableReason: complete ? null : missing,
  };
}

function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return typeof value === "string" ? value : String(value);
  }
}

function finiteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function safeIdentifier(value: unknown, code: string, max = 256): string {
  if (typeof value !== "string" || !value || value.length > max || /[\u0000-\u001f]/u.test(value)) {
    throw new B6ProtocolError(code, "unsafe or empty identifier");
  }
  return value;
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[], code: string): void {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((entry, index) => entry !== expected[index])) {
    throw new B6ProtocolError(code, "unexpected object fields");
  }
}

function hex64(value: unknown): boolean {
  return typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
}
