import { execFile, spawn, type ChildProcess } from "node:child_process";
import { closeSync, openSync } from "node:fs";
import { mkdir, readFile, realpath, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { promisify } from "node:util";
import { randomBytes, randomUUID } from "node:crypto";
import {
  B6_CLI_VERSION,
  B6_MODEL,
  B6_ROUTE_ID,
  b6HostConfig,
  b6PluginSource,
  b6SessionCreateBody,
  compareB6EffectiveModel,
  digestB6,
  exactB6ToolCall,
  inspectB6Context,
  inspectB6LocationConfig,
  inspectB6OpenApi,
  inspectB6Permissions,
  inspectB6PluginInventory,
  inspectB6RouteInventory,
  b6IntegrationAuthenticated,
  type B6CallRole,
  type B6ContextInspection,
  type B6ContextUsage,
  type B6EffectiveComparison,
  type B6ModelRef,
  type B6OpenApiInspection,
  type B6PluginInventory,
  type B6RouteInventory,
  type B6ToolObservation,
} from "./experiment-b6-protocol.js";

const execFileAsync = promisify(execFile);
const OUTPUT_CAP_BYTES = 4 * 1024 * 1024;
const STDERR_CAP_BYTES = 16 * 1024;
const START_TIMEOUT_MS = 20_000;
const CALL_TIMEOUT_MS = 30_000;
const POLL_INTERVAL_MS = 500;

export interface B6HostPreflight {
  readonly cliVersion: string | null;
  readonly cliMatchesPin: boolean;
  readonly serverVersion: string | null;
  readonly ready: {
    readonly method: "opencode-api-server.info";
    readonly attempts: number;
    readonly durationMs: number;
  };
  readonly openapiProbe: {
    readonly invocation: "opencode api get /openapi.json --server <loopback>";
    readonly attempts: number;
    readonly durationMs: number;
    readonly stdoutBytes: number | null;
  };
  readonly openapi: B6OpenApiInspection | null;
  readonly route: B6RouteInventory;
  readonly authenticated: boolean;
  readonly neutralSession: {
    readonly modelReadbackExact: boolean;
    readonly permissionsExact: boolean;
    readonly locationReadbackExact: boolean;
  };
  readonly crossLocation: {
    readonly configExact: boolean;
    readonly configBlockers: readonly string[];
    readonly pluginInventory: B6PluginInventory | null;
    readonly sessionModelReadbackExact: boolean;
    readonly sessionPermissionsExact: boolean;
  };
  readonly blockers: readonly string[];
  readonly modelDispatched: false;
}

export type B6OperationStage =
  | "not-attempted"
  | "attempted"
  | "succeeded"
  | "failed"
  | "timeout-ambiguous"
  | "cancelled";

export interface B6CallStages {
  readonly sessionCreate: B6OperationStage;
  readonly sessionReadback: B6OperationStage;
  readonly beforePromptBinding: B6OperationStage;
  readonly sessionPrompt: B6OperationStage;
  readonly sessionWait: B6OperationStage;
  readonly sessionContext: B6OperationStage;
  readonly resultParse: B6OperationStage;
  readonly cleanup: B6OperationStage;
}

export interface B6CallObservation {
  readonly kind: "model-call";
  readonly callId: string;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly role: B6CallRole;
  readonly promptSha256: string;
  readonly outcome: "pass" | "fail" | "timeout" | "transport-unavailable" | "cancelled";
  readonly failReason: string | null;
  readonly steps: readonly string[];
  readonly durationMs: number;
  readonly sessionHash: string | null;
  readonly requestedRoute: typeof B6_ROUTE_ID;
  readonly stages: B6CallStages;
  readonly sessionReadbackModelExact: boolean | null;
  readonly sessionReadbackPermissionsExact: boolean | null;
  readonly promptDispatch: "known-not-dispatched" | "known-submitted" | "unknown-timeout-or-interruption";
  readonly effectiveModels: readonly (B6ModelRef | null)[];
  readonly allEffectiveModelsExact: boolean | null;
  readonly effectiveComparisons: readonly B6EffectiveComparison[];
  readonly terminalIdle: string | null;
  readonly finalAssistantBytes: number | null;
  readonly finalAssistantSha256: string | null;
  readonly parseOutcome: "matched" | "mismatch" | "not-attempted";
  readonly parsedResult: "candidate-valid" | "APPROVE" | "REJECT" | "ADVANCE" | "WAIT" | "adapter-triggered" | null;
  readonly usage: B6ContextUsage;
  readonly tools: readonly B6ToolObservation[];
  readonly customToolExact: boolean | null;
  readonly customToolRequestBound: boolean | null;
  readonly cliVersion: string;
}

/** Private only. Never spread into the public B6 report or call ledger. */
export interface B6PrivateCallArtifact {
  readonly prompt: string;
  readonly finalAssistantText: string | null;
  readonly rawContext: unknown | null;
}

export interface B6LiveCall<T> {
  readonly answer: T | null;
  readonly observation: B6CallObservation;
  readonly privateArtifact: B6PrivateCallArtifact;
}

export interface B6CallOptions<T> {
  readonly role: B6CallRole;
  readonly prompt: string;
  readonly parse: (text: string) => T | null;
  readonly workspace: string;
  readonly laneTimeoutMs: number;
  readonly nonce: string;
  readonly signal?: AbortSignal;
  readonly expectedCustomToolStatus?: "completed" | "error";
  readonly beforePrompt?: (binding: { sessionID: string; agent: string; workspace: string }) => void | Promise<void>;
  readonly verifyHostCallBinding?: (tool: B6ToolObservation) => boolean;
}

export interface B6PluginBuild {
  readonly directory: string;
  readonly sourcePath: string;
  readonly packagePath: string;
  readonly workspace: string;
  readonly configPath: string;
  readonly executionMode: "generated-javascript-executed-directly";
  readonly sourceSha256: string;
  readonly packageSha256: string;
  readonly configSha256: string;
}

interface RunningHost {
  readonly proc: ChildProcess;
  readonly url: string;
  readonly logPath: string;
  readonly env: NodeJS.ProcessEnv;
  readonly bin: string;
  readonly root: string;
  readonly readyAttempts: number;
  readonly readyDurationMs: number;
}

interface CliResult {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  readonly cancelled: boolean;
}

export interface B6HostStopVerification {
  readonly requested: boolean;
  readonly exited: boolean;
  readonly forcedKill: boolean;
  readonly alreadyExited: boolean;
  readonly durationMs: number;
  readonly exitCode: number | null;
}

export class B6LiveHost {
  private constructor(
    private readonly host: RunningHost,
    private readonly preflightResult: B6HostPreflight,
  ) {}

  static async start(options: {
    bin?: string;
    experimentRoot: string;
    isolatedXdgRoot: string;
    isolatedExternalDataOnly?: boolean;
    neutralWorkspace: string;
    crossWorkspace: string;
    crossPluginSourcePath: string;
    crossConfigPath: string;
    laneTimeoutMs: number;
  }): Promise<B6LiveHost> {
    const bin = options.bin ?? "opencode";
    const host = await startIsolatedHost({
      bin,
      experimentRoot: options.experimentRoot,
      isolatedXdgRoot: options.isolatedXdgRoot,
      isolatedExternalDataOnly: options.isolatedExternalDataOnly === true,
    });
    try {
      const preflight = await hostPreflight(host, options);
      return new B6LiveHost(host, preflight);
    } catch (error) {
      await stopHost(host);
      throw error;
    }
  }

  preflight(): B6HostPreflight {
    return this.preflightResult;
  }

  async call<T>(options: B6CallOptions<T>): Promise<B6LiveCall<T>> {
    const started = Date.now();
    const startedAt = new Date().toISOString();
    const callId = `b6-call-${randomUUID()}`;
    const steps: string[] = [];
    const stages: Record<keyof B6CallStages, B6OperationStage> = {
      sessionCreate: "not-attempted",
      sessionReadback: "not-attempted",
      beforePromptBinding: "not-attempted",
      sessionPrompt: "not-attempted",
      sessionWait: "not-attempted",
      sessionContext: "not-attempted",
      resultParse: "not-attempted",
      cleanup: "not-attempted",
    };
    const laneTimeoutMs = Math.max(1, options.laneTimeoutMs);
    const timeoutAt = started + laneTimeoutMs;
    let sessionID: string | null = null;
    let rawContext: unknown | null = null;
    let finalAssistantText: string | null = null;
    let finished = false;

    const finish = async (
      outcome: B6CallObservation["outcome"],
      failReason: string | null,
      answer: T | null = null,
      extra: Partial<B6CallObservation> = {},
    ): Promise<B6LiveCall<T>> => {
      if (finished) throw new Error("B6 call settled twice");
      if (sessionID) {
        stages.cleanup = "attempted";
        if (options.signal?.aborted) {
          await apiCli(this.host, "session.interrupt", { resume: false }, { sessionID }, 5_000).catch(() => undefined);
        }
        const removed = await apiCli(this.host, "session.remove", undefined, { sessionID }, 5_000).catch(() => null);
        stages.cleanup = removed && !removed.timedOut && removed.code === 0 ? "succeeded" :
          removed?.timedOut ? "timeout-ambiguous" : "failed";
      } else {
        stages.cleanup = "not-attempted";
      }
      finished = true;
      const observation: B6CallObservation = {
        kind: "model-call",
        callId,
        startedAt,
        finishedAt: new Date().toISOString(),
        role: options.role,
        promptSha256: digestB6(options.prompt),
        outcome,
        failReason,
        steps: [...steps],
        durationMs: Date.now() - started,
        sessionHash: null,
        requestedRoute: B6_ROUTE_ID,
        sessionReadbackModelExact: null,
        sessionReadbackPermissionsExact: null,
        promptDispatch: "known-not-dispatched",
        effectiveModels: [],
        allEffectiveModelsExact: null,
        effectiveComparisons: [],
        terminalIdle: null,
        finalAssistantBytes: null,
        finalAssistantSha256: null,
        parseOutcome: "not-attempted",
        parsedResult: null,
        usage: unavailableUsage("call did not reach host settlement"),
        tools: [],
        customToolExact: options.expectedCustomToolStatus ? false : null,
        customToolRequestBound: options.expectedCustomToolStatus ? false : null,
        cliVersion: this.preflightResult.cliVersion ?? "unavailable",
        ...extra,
        stages: { ...stages },
      };
      return {
        answer,
        observation,
        privateArtifact: {
          prompt: options.prompt,
          finalAssistantText,
          rawContext,
        },
      };
    };

    if (this.preflightResult.blockers.length > 0) {
      return await finish("transport-unavailable", this.preflightResult.blockers[0]!, null, {
        usage: unavailableUsage("host preflight blocked before dispatch"),
      });
    }
    if (options.signal?.aborted) return await finish("cancelled", "cancelled-before-dispatch");

    try {
      stages.sessionCreate = "attempted";
      const sessionBody = b6SessionCreateBody(options.workspace, options.role);
      const create = await apiCli(this.host, "session.create", sessionBody, undefined,
        remaining(timeoutAt), options.signal);
      if (create.cancelled) {
        stages.sessionCreate = "cancelled";
        return await finish("cancelled", "session.create-cancelled");
      }
      if (create.timedOut) {
        stages.sessionCreate = "timeout-ambiguous";
        return await finish("timeout", "session.create-timeout-ambiguous-before-prompt");
      }
      if (create.code !== 0) {
        stages.sessionCreate = "failed";
        return await finish("fail", normalizeB6HostFailure("session.create", create));
      }
      const created = dataRecord(parseJsonLoose(create.stdout));
      sessionID = typeof created?.["id"] === "string" ? created["id"] as string : null;
      if (!sessionID) {
        stages.sessionCreate = "failed";
        return await finish("fail", "session.create-id-unreadable");
      }
      stages.sessionCreate = "succeeded";
      const sessionHash = hashSession(options.nonce, sessionID);
      steps.push("created");

      stages.sessionReadback = "attempted";
      const readback = await apiCli(this.host, "session.get", undefined, { sessionID }, remaining(timeoutAt), options.signal);
      if (readback.cancelled) {
        stages.sessionReadback = "cancelled";
        return await finish("cancelled", "session.get-cancelled", null, { sessionHash });
      }
      if (readback.timedOut) {
        stages.sessionReadback = "timeout-ambiguous";
        return await finish("timeout", "session.get-timeout-before-prompt", null, { sessionHash });
      }
      if (readback.code !== 0) {
        stages.sessionReadback = "failed";
        return await finish("fail", normalizeB6HostFailure("session.get", readback), null, { sessionHash });
      }
      const readbackValue = parseJsonLoose(readback.stdout);
      const readbackRecord = dataRecord(readbackValue);
      const readbackModelExact = modelRefExact(readbackRecord?.["model"]);
      const permissionInspection = inspectB6Permissions(readbackValue, options.role === "adapter-trigger");
      stages.sessionReadback = readbackModelExact && permissionInspection.exact ? "succeeded" : "failed";
      if (!readbackModelExact) {
        return await finish("fail", "session-model-readback-mismatch", null, {
          sessionHash,
          sessionReadbackModelExact: false,
          sessionReadbackPermissionsExact: permissionInspection.exact,
        });
      }
      if (!permissionInspection.exact) {
        return await finish("fail", "session-permission-readback-mismatch", null, {
          sessionHash,
          sessionReadbackModelExact: true,
          sessionReadbackPermissionsExact: false,
        });
      }
      steps.push("session-readback-verified");

      if (options.beforePrompt) {
        stages.beforePromptBinding = "attempted";
        try {
          await options.beforePrompt({
            sessionID,
            agent: sessionBody.agent,
            workspace: await realpath(options.workspace),
          });
          stages.beforePromptBinding = "succeeded";
        } catch (error) {
          stages.beforePromptBinding = "failed";
          return await finish("fail", `before-prompt-binding-failed:${safeFailureCode(error)}`, null, {
            sessionHash,
            sessionReadbackModelExact: true,
            sessionReadbackPermissionsExact: true,
          });
        }
      } else {
        stages.beforePromptBinding = "not-attempted";
      }

      if (options.signal?.aborted) {
        return await finish("cancelled", "cancelled-before-session.prompt", null, {
          sessionHash,
          sessionReadbackModelExact: true,
          sessionReadbackPermissionsExact: true,
        });
      }
      stages.sessionPrompt = "attempted";
      const prompt = await apiCli(this.host, "session.prompt", { text: options.prompt }, { sessionID }, remaining(timeoutAt), options.signal);
      if (prompt.cancelled) {
        stages.sessionPrompt = "cancelled";
        return await finish("cancelled", "session.prompt-cancelled-ambiguous", null, {
          sessionHash,
          sessionReadbackModelExact: true,
          sessionReadbackPermissionsExact: true,
          promptDispatch: "unknown-timeout-or-interruption",
        });
      }
      if (prompt.timedOut) {
        stages.sessionPrompt = "timeout-ambiguous";
        return await finish("timeout", "session.prompt-timeout-ambiguous", null, {
          sessionHash,
          sessionReadbackModelExact: true,
          sessionReadbackPermissionsExact: true,
          promptDispatch: "unknown-timeout-or-interruption",
        });
      }
      if (prompt.code !== 0) {
        stages.sessionPrompt = "failed";
        return await finish("fail", normalizeB6HostFailure("session.prompt", prompt), null, {
          sessionHash,
          sessionReadbackModelExact: true,
          sessionReadbackPermissionsExact: true,
        });
      }
      stages.sessionPrompt = "succeeded";
      steps.push("prompted");

      let context: B6ContextInspection | null = null;
      while (Date.now() < timeoutAt && !options.signal?.aborted) {
        stages.sessionWait = "attempted";
        const wait = await apiCli(this.host, "experimental.session.wait", undefined, { sessionID },
          Math.min(CALL_TIMEOUT_MS, remaining(timeoutAt)), options.signal);
        if (wait.cancelled) {
          stages.sessionWait = "cancelled";
          break;
        }
        if (wait.timedOut) {
          stages.sessionWait = "timeout-ambiguous";
        } else if (wait.code !== 0) {
          stages.sessionWait = "failed";
          steps.push("wait-transport-error");
        } else {
          stages.sessionWait = "succeeded";
        }
        stages.sessionContext = "attempted";
        const response = await apiCli(this.host, "session.context", undefined, { sessionID },
          Math.min(CALL_TIMEOUT_MS, remaining(timeoutAt)), options.signal);
        if (response.cancelled) {
          stages.sessionContext = "cancelled";
          break;
        }
        if (response.timedOut) {
          stages.sessionContext = "timeout-ambiguous";
          break;
        }
        if (response.code !== 0) {
          stages.sessionContext = "failed";
        } else {
          const parsedContext = parseJsonLoose(response.stdout);
          rawContext = parsedContext;
          context = inspectB6Context(parsedContext);
          stages.sessionContext = "succeeded";
          if (context.terminalIdle !== null) {
            steps.push(`idle:${context.terminalIdle}`);
            break;
          }
        }
        const pause = Math.min(POLL_INTERVAL_MS, remaining(timeoutAt));
        if (pause > 0) await abortablePause(pause, options.signal);
      }
      const common = {
        sessionHash,
        sessionReadbackModelExact: true,
        sessionReadbackPermissionsExact: true,
        promptDispatch: "known-submitted" as const,
      };
      if (options.signal?.aborted) {
        return await finish("cancelled", "cancelled-after-session.prompt", null, common);
      }
      if (!context || context.terminalIdle === null) {
        return await finish("timeout", "deadline-exceeded-without-idle", null, common);
      }
      const comparisons = context.assistants.map((assistant) => compareB6EffectiveModel(assistant.model));
      const effectiveModels = context.assistants.map(({ model }) => model);
      finalAssistantText = context.finalAssistant?.text ?? null;
      const settled: Partial<B6CallObservation> = {
        ...common,
        effectiveModels,
        allEffectiveModelsExact: context.assistantModelsExact,
        effectiveComparisons: comparisons,
        terminalIdle: context.terminalIdle,
        finalAssistantBytes: context.finalAssistant?.serializedBytes ?? null,
        finalAssistantSha256: context.finalAssistant?.sha256 ?? null,
        usage: context.usage,
        tools: context.tools,
      };
      if (context.terminalIdle !== "succeeded") {
        return await finish("fail", `host-outcome-${context.terminalIdle}`, null, settled);
      }
      if (!context.assistantModelsExact) {
        const mismatch = comparisons.find((comparison) => !comparison.match);
        return await finish("fail", mismatch?.reason ?? "effective-model-absent", null, settled);
      }
      if (!context.finalAssistant) return await finish("fail", "effective-assistant-unavailable", null, settled);
      if (options.expectedCustomToolStatus) {
        const matching = context.tools.filter(({ name }) => name === "self_kernel_advance_b6");
        const tool = matching[0];
        const customToolExact = context.tools.length === 1 && matching.length === 1 && tool !== undefined &&
          exactB6ToolCall(tool) && tool.status === options.expectedCustomToolStatus;
        const customToolRequestBound = customToolExact && options.verifyHostCallBinding
          ? options.verifyHostCallBinding(tool)
          : customToolExact;
        Object.assign(settled, { customToolExact, customToolRequestBound });
        if (!customToolExact) return await finish("fail", "installed-custom-tool-not-exact", null, settled);
        if (!customToolRequestBound) return await finish("fail", "installed-custom-tool-binding-missing", null, settled);
      } else if (context.tools.length > 0) {
        return await finish("fail", "unexpected-tool-execution", null, settled);
      }
      stages.resultParse = "attempted";
      let answer: T | null = null;
      try {
        answer = options.parse(context.finalAssistant.text);
      } catch {
        answer = null;
      }
      if (answer === null) {
        stages.resultParse = "failed";
        return await finish("fail", "task-result-mismatch", null, { ...settled, parseOutcome: "mismatch" });
      }
      stages.resultParse = "succeeded";
      steps.push("matched-and-parsed");
      return await finish("pass", null, answer, {
        ...settled,
        parseOutcome: "matched",
        parsedResult: parsedResultLabel(options.role, answer),
      });
    } catch (error) {
      return await finish("fail", `recorder-exception:${safeFailureCode(error)}`, null, {
        promptDispatch: stages.sessionPrompt === "succeeded" ? "known-submitted" :
          stages.sessionPrompt === "attempted" || stages.sessionPrompt === "timeout-ambiguous"
            ? "unknown-timeout-or-interruption"
            : "known-not-dispatched",
      });
    }
  }

  async stop(): Promise<B6HostStopVerification> {
    return await stopHost(this.host);
  }

}

export async function buildB6PluginLocation(
  hostRoot: string,
  crossWorkspace: string,
  socketPath: string,
): Promise<B6PluginBuild> {
  void hostRoot;
  const directory = join(crossWorkspace, ".opencode", "plugins", "experiment-b6");
  await Promise.all([
    mkdir(directory, { recursive: true, mode: 0o700 }),
    mkdir(crossWorkspace, { recursive: true, mode: 0o700 }),
  ]);
  const source = b6PluginSource(socketPath);
  const config = `${JSON.stringify(b6HostConfig(), null, 2)}\n`;
  const configPath = join(crossWorkspace, "opencode.jsonc");
  const packagePath = join(directory, "package.json");
  const packageText = `${JSON.stringify({
    name: "opencode-experiment-b6-review-advance",
    version: "0.0.0-b6",
    type: "module",
    main: "index.js",
    exports: "./index.js",
  }, null, 2)}\n`;
  await Promise.all([
    writeFile(packagePath, packageText, { mode: 0o600 }),
    writeFile(join(directory, "index.js"), source, { mode: 0o600 }),
    writeFile(configPath, config, { mode: 0o600 }),
  ]);
  return {
    directory: await realpath(directory),
    sourcePath: await realpath(join(directory, "index.js")),
    packagePath: await realpath(packagePath),
    workspace: await realpath(crossWorkspace),
    configPath: await realpath(configPath),
    executionMode: "generated-javascript-executed-directly",
    sourceSha256: digestB6(source),
    packageSha256: digestB6(packageText),
    configSha256: digestB6(config),
  };
}

export interface B6PluginRuntimeVerification {
  readonly sourceMatches: boolean;
  readonly packageMatches: boolean;
  readonly configMatches: boolean;
  readonly exact: boolean;
  readonly sourceSha256: string;
  readonly packageSha256: string;
  readonly configSha256: string;
}

export async function verifyB6PluginBuild(build: B6PluginBuild): Promise<B6PluginRuntimeVerification> {
  const [sourceSha256, packageSha256, configSha256] = await Promise.all([
    digestB6(await readFile(build.sourcePath)),
    digestB6(await readFile(build.packagePath)),
    digestB6(await readFile(build.configPath)),
  ]);
  const sourceMatches = sourceSha256 === build.sourceSha256;
  const packageMatches = packageSha256 === build.packageSha256;
  const configMatches = configSha256 === build.configSha256;
  return {
    sourceMatches,
    packageMatches,
    configMatches,
    exact: sourceMatches && packageMatches && configMatches,
    sourceSha256,
    packageSha256,
    configSha256,
  };
}

export function normalizeB6HostFailure(stage: string, result: CliResult): string {
  const text = `${result.stdout}\n${result.stderr}`.toLowerCase();
  if (/(?:insufficient[_ -]?quota|quota exceeded|rate[ -]?limit|\b429\b)/u.test(text)) {
    return "host-quota-or-rate-limit";
  }
  if (/(?:unauthorized|forbidden|authentication|\bauth\b)/u.test(text)) return "host-auth-unavailable";
  if (/(?:model.*not found|model.*unavailable|unknown model)/u.test(text)) return "host-model-unavailable";
  if (/(?:connection refused|econnrefused|server.*unavailable)/u.test(text)) return "host-connection-unavailable";
  return `${stage}-exit-${String(result.code)}`;
}

export function unavailableB6Observation(
  role: B6CallRole,
  prompt: string,
  reason: string,
  cliVersion: string | null,
): B6CallObservation {
  const at = new Date().toISOString();
  return {
    kind: "model-call",
    callId: `b6-unavailable-${randomUUID()}`,
    startedAt: at,
    finishedAt: at,
    role,
    promptSha256: digestB6(prompt),
    outcome: "transport-unavailable",
    failReason: reason,
    steps: [],
    durationMs: 0,
    sessionHash: null,
    requestedRoute: B6_ROUTE_ID,
    stages: {
      sessionCreate: "not-attempted",
      sessionReadback: "not-attempted",
      beforePromptBinding: "not-attempted",
      sessionPrompt: "not-attempted",
      sessionWait: "not-attempted",
      sessionContext: "not-attempted",
      resultParse: "not-attempted",
      cleanup: "not-attempted",
    },
    sessionReadbackModelExact: null,
    sessionReadbackPermissionsExact: null,
    promptDispatch: "known-not-dispatched",
    effectiveModels: [],
    allEffectiveModelsExact: null,
    effectiveComparisons: [],
    terminalIdle: null,
    finalAssistantBytes: null,
    finalAssistantSha256: null,
    parseOutcome: "not-attempted",
    parsedResult: null,
    usage: unavailableUsage(reason),
    tools: [],
    customToolExact: role === "adapter-trigger" ? false : null,
    customToolRequestBound: role === "adapter-trigger" ? false : null,
    cliVersion: cliVersion ?? "unavailable",
  };
}

async function hostPreflight(
  host: RunningHost,
  options: Parameters<typeof B6LiveHost.start>[0],
): Promise<B6HostPreflight> {
  const blockers: string[] = [];
  const version = await cliText(host, ["--version"], START_TIMEOUT_MS);
  const cliVersion = version.trim().replace(/^opencode\s+/iu, "").replace(/^v/u, "") || null;
  const cliMatchesPin = cliVersion === B6_CLI_VERSION;
  if (!cliMatchesPin) blockers.push(`B6_CLI_VERSION_MISMATCH:${cliVersion ?? "unavailable"}`);

  const serverInfo = dataRecord(parseJsonLoose((await apiCliRaw(host, [
    "api", "server.info", "--server", host.url,
  ], START_TIMEOUT_MS)).stdout));
  const serverVersion = typeof serverInfo?.["version"] === "string" ? serverInfo["version"] as string : null;
  if (serverVersion !== B6_CLI_VERSION) blockers.push(`B6_SERVER_VERSION_MISMATCH:${serverVersion ?? "unavailable"}`);

  let openapi: B6OpenApiInspection | null = null;
  let openapiAttempts = 0;
  let openapiStdoutBytes: number | null = null;
  const openapiStarted = Date.now();
  try {
    const probe = await waitFor(async () => {
      openapiAttempts += 1;
      const result = await apiOpenApiExec(host, Math.min(START_TIMEOUT_MS, 5_000));
      openapiStdoutBytes = result.stdoutBytes;
      const inspection = inspectB6OpenApi(result.value);
      return { inspection };
    }, 10_000);
    openapi = probe.inspection;
    if (!openapi.exact) blockers.push("B6_OPENAPI_PIN_MISMATCH");
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error
      ? String(error.code)
      : error instanceof Error && error.message.includes("E_B6_OPENAPI")
        ? "E_B6_OPENAPI"
        : "request";
    blockers.push(`B6_OPENAPI_UNAVAILABLE:${code}`);
  }
  const openapiDurationMs = Date.now() - openapiStarted;

  const model = await apiJson(host, "model.list", undefined, {
    "location[directory]": options.neutralWorkspace,
  });
  const route = inspectB6RouteInventory(model);
  if (!route.present) blockers.push(route.matchCount > 1 ? "B6_MODEL_ROUTE_AMBIGUOUS" : "B6_MODEL_ROUTE_UNAVAILABLE");
  if (route.present && !route.variantPresent) blockers.push("B6_MODEL_VARIANT_UNAVAILABLE");
  if (route.present && !route.enabled) blockers.push("B6_MODEL_ROUTE_DISABLED");
  const authenticated = b6IntegrationAuthenticated(await apiJson(host, "integration.list"));
  if (!authenticated) blockers.push("B6_PROVIDER_AUTH_UNAVAILABLE");

  const neutralWorkspace = await realpath(options.neutralWorkspace);
  const neutralSession = await inspectSessionPreflight(host, neutralWorkspace, false, options.laneTimeoutMs);
  if (!neutralSession.modelReadbackExact) blockers.push("B6_NEUTRAL_SESSION_MODEL_MISMATCH");
  if (!neutralSession.permissionsExact) blockers.push("B6_NEUTRAL_SESSION_PERMISSIONS_MISMATCH");
  if (!neutralSession.locationReadbackExact) blockers.push("B6_NEUTRAL_SESSION_LOCATION_MISMATCH");

  const crossWorkspace = await realpath(options.crossWorkspace);
  const canonicalConfigPath = await realpath(options.crossConfigPath);
  const pluginSourcePath = await realpath(options.crossPluginSourcePath);
  const configInspection = inspectB6LocationConfig(
    await apiJson(host, "config.get", undefined, { "location[directory]": crossWorkspace }),
    canonicalConfigPath,
  );
  blockers.push(...configInspection.blockers);
  let pluginInventory: B6PluginInventory | null = null;
  try {
    pluginInventory = inspectB6PluginInventory(
      await apiJson(host, "plugin.list", undefined, { "location[directory]": crossWorkspace }),
      pluginSourcePath,
    );
    if (!pluginInventory.exact) blockers.push("B6_PLUGIN_INVENTORY_NOT_EXACT");
  } catch {
    blockers.push("B6_PLUGIN_INVENTORY_UNAVAILABLE");
  }
  const crossSession = await inspectSessionPreflight(host, crossWorkspace, true, options.laneTimeoutMs);
  if (!crossSession.modelReadbackExact) blockers.push("B6_CROSS_SESSION_MODEL_MISMATCH");
  if (!crossSession.permissionsExact) blockers.push("B6_CROSS_SESSION_PERMISSIONS_MISMATCH");
  if (!crossSession.locationReadbackExact) blockers.push("B6_CROSS_SESSION_LOCATION_MISMATCH");

  return {
    cliVersion,
    cliMatchesPin,
    serverVersion,
    ready: {
      method: "opencode-api-server.info",
      attempts: host.readyAttempts,
      durationMs: host.readyDurationMs,
    },
    openapiProbe: {
      invocation: "opencode api get /openapi.json --server <loopback>",
      attempts: openapiAttempts,
      durationMs: openapiDurationMs,
      stdoutBytes: openapiStdoutBytes,
    },
    openapi,
    route,
    authenticated,
    neutralSession,
    crossLocation: {
      configExact: configInspection.exact,
      configBlockers: configInspection.blockers,
      pluginInventory,
      sessionModelReadbackExact: crossSession.modelReadbackExact,
      sessionPermissionsExact: crossSession.permissionsExact,
    },
    blockers: [...new Set(blockers)],
    modelDispatched: false,
  };
}

async function inspectSessionPreflight(
  host: RunningHost,
  workspace: string,
  customTool: boolean,
  timeoutMs: number,
): Promise<{ modelReadbackExact: boolean; permissionsExact: boolean; locationReadbackExact: boolean }> {
  const role: B6CallRole = customTool ? "adapter-trigger" : "reviewer";
  const createdValue = await apiJson(host, "session.create", b6SessionCreateBody(workspace, role), undefined, timeoutMs);
  const created = dataRecord(createdValue);
  const sessionID = typeof created?.["id"] === "string" ? created["id"] as string : null;
  if (!sessionID) {
    return { modelReadbackExact: false, permissionsExact: false, locationReadbackExact: false };
  }
  try {
    const readback = await apiJson(host, "session.get", undefined, { sessionID }, timeoutMs);
    const record = dataRecord(readback);
    const location = record && asRecord(record["location"]);
    let storedLocationExact = false;
    if (typeof location?.["directory"] === "string") {
      storedLocationExact = await realpath(location["directory"] as string).then((stored) => stored === workspace).catch(() => false);
    }
    return {
      modelReadbackExact: modelRefExact(record?.["model"]),
      permissionsExact: inspectB6Permissions(readback, customTool).exact,
      locationReadbackExact: storedLocationExact,
    };
  } finally {
    await apiCli(host, "session.remove", undefined, { sessionID }, timeoutMs).catch(() => undefined);
  }
}

async function startIsolatedHost(options: {
  bin: string;
  experimentRoot: string;
  isolatedXdgRoot: string;
  isolatedExternalDataOnly: boolean;
}): Promise<RunningHost> {
  const requestedXdg = resolve(options.isolatedXdgRoot);
  const tempRoot = await realpath(tmpdir());
  const xdg = options.isolatedExternalDataOnly ? await realpath(requestedXdg) : requestedXdg;
  const canonicalXdgForBoundary = options.isolatedExternalDataOnly ? xdg : await realpathIfPresent(xdg);
  if (canonicalXdgForBoundary !== tempRoot && !canonicalXdgForBoundary.startsWith(`${tempRoot}/`)) {
    throw new Error("B6 isolated XDG root must remain inside the disposable system temp directory");
  }
  const password = `b6-${randomBytes(18).toString("hex")}`;
  const env = { ...process.env } as NodeJS.ProcessEnv;
  for (const key of Object.keys(env)) {
    if (key.startsWith("OPENCODE_") || key === "GH_TOKEN" || /(?:GITHUB|COPILOT).*TOKEN/iu.test(key)) {
      delete env[key];
    }
  }
  const freshRoot = await realpath(options.experimentRoot);
  let dataHome = join(xdg, "xdg", "data");
  if (options.isolatedExternalDataOnly) {
    const marker = await readFile(join(xdg, ".self-kernel-a4-owned"), "utf8");
    if (marker !== "self-kernel.experiment-a4.isolated-xdg/1\n") {
      throw new Error("B6 external-data mode requires the operator-authorized marked A4 XDG root");
    }
    const canonicalRoot = await realpath(xdg);
    dataHome = await realpath(join(canonicalRoot, "xdg", "data"));
    const relativeData = relative(canonicalRoot, dataHome);
    if (!relativeData || relativeData.startsWith("..") || resolve(dataHome) === resolve(canonicalRoot)) {
      throw new Error("B6 external XDG data directory is outside its marked root");
    }
  }
  Object.assign(env, {
    HOME: join(freshRoot, "host-home"),
    XDG_CONFIG_HOME: join(freshRoot, "host-xdg", "config"),
    XDG_DATA_HOME: dataHome,
    XDG_CACHE_HOME: join(freshRoot, "host-xdg", "cache"),
    XDG_STATE_HOME: join(freshRoot, "host-xdg", "state"),
    OPENCODE_PASSWORD: password,
    OPENCODE_DISABLE_AUTOUPDATE: "1",
  });
  await mkdir(options.experimentRoot, { recursive: true, mode: 0o700 });
  await Promise.all([
    mkdir(env["HOME"]!, { recursive: true, mode: 0o700 }),
    mkdir(env["XDG_CONFIG_HOME"]!, { recursive: true, mode: 0o700 }),
    mkdir(env["XDG_DATA_HOME"]!, { recursive: true, mode: 0o700 }),
    mkdir(env["XDG_CACHE_HOME"]!, { recursive: true, mode: 0o700 }),
    mkdir(env["XDG_STATE_HOME"]!, { recursive: true, mode: 0o700 }),
  ]);
  const port = await freePort();
  const logPath = join(options.experimentRoot, "opencode-serve.log");
  const out = openSync(logPath, "w", 0o600);
  let proc: ChildProcess;
  try {
    proc = spawn(options.bin, ["serve", "--hostname", "127.0.0.1", "--port", String(port)], {
      cwd: options.experimentRoot,
      env,
      stdio: ["ignore", out, out],
      detached: false,
    });
  } finally {
    closeSync(out);
  }
  const mutableHost = {
    proc,
    url: `http://127.0.0.1:${port}`,
    logPath,
    env,
    bin: options.bin,
    root: options.experimentRoot,
    readyAttempts: 0,
    readyDurationMs: 0,
  };
  const host: RunningHost = mutableHost;
  const readyStarted = Date.now();
  await waitFor(async () => {
    mutableHost.readyAttempts += 1;
    if (proc.exitCode !== null) throw new Error(`isolated OpenCode exited (${proc.exitCode})`);
    const result = await apiCliRaw(host, ["api", "server.info", "--server", host.url], 3_000);
    return result.code === 0 && parseJsonLoose(result.stdout) ? true : null;
  }, START_TIMEOUT_MS);
  mutableHost.readyDurationMs = Date.now() - readyStarted;
  return host;
}

async function stopHost(host: RunningHost): Promise<B6HostStopVerification> {
  return await stopB6ChildProcess(host.proc);
}

/** Verify bounded termination of the recorder-owned isolated host process. */
export async function stopB6ChildProcess(proc: ChildProcess): Promise<B6HostStopVerification> {
  const started = Date.now();
  if (proc.exitCode !== null) {
    return {
      requested: false,
      exited: true,
      forcedKill: false,
      alreadyExited: true,
      durationMs: 0,
      exitCode: proc.exitCode,
    };
  }
  let forcedKill = false;
  proc.kill("SIGTERM");
  const exited = await new Promise<boolean>((resolveStop) => {
    const timer = setTimeout(() => {
      forcedKill = true;
      proc.kill("SIGKILL");
      const guard = setTimeout(() => resolveStop(false), 2_000);
      proc.once("exit", () => {
        clearTimeout(guard);
        resolveStop(true);
      });
    }, 5_000);
    proc.once("exit", () => {
      clearTimeout(timer);
      resolveStop(true);
    });
  });
  return {
    requested: true,
    exited,
    forcedKill,
    alreadyExited: false,
    durationMs: Date.now() - started,
    exitCode: proc.exitCode,
  };
}

async function freePort(): Promise<number> {
  return await new Promise<number>((resolvePort, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close(() => resolvePort(port));
    });
  });
}

async function waitFor<T>(check: () => Promise<T | null>, timeoutMs: number): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown = null;
  while (Date.now() < deadline) {
    try {
      const result = await check();
      if (result !== null) return result;
    } catch (error) {
      last = error;
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, 150));
  }
  throw new Error(`timed out after ${timeoutMs}ms${last ? `: ${String(last)}` : ""}`);
}

async function apiOpenApiExec(host: RunningHost, timeoutMs: number): Promise<{
  value: unknown;
  stdoutBytes: number;
}> {
  const { stdout } = await execFileAsync(host.bin, [
    "api", "get", "/openapi.json", "--server", host.url,
  ], {
    cwd: host.root,
    env: host.env,
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  return { value: parseJsonLoose(stdout), stdoutBytes: Buffer.byteLength(stdout, "utf8") };
}

async function apiJson(
  host: RunningHost,
  operation: string,
  data?: unknown,
  params?: Record<string, string>,
  timeoutMs = 60_000,
): Promise<unknown> {
  const result = await apiCli(host, operation, data, params, timeoutMs);
  if (result.timedOut || result.cancelled || result.code !== 0) throw new Error(`B6 ${operation} preflight failed`);
  return parseJsonLoose(result.stdout);
}

async function apiCli(
  host: RunningHost,
  operation: string,
  data?: unknown,
  params?: Record<string, string>,
  timeoutMs = 60_000,
  signal?: AbortSignal,
): Promise<CliResult> {
  const args = ["api", operation, "--server", host.url];
  for (const [key, value] of Object.entries(params ?? {})) args.push("--param", `${key}=${value}`);
  if (data !== undefined) args.push("--data", JSON.stringify(data));
  return await apiCliRaw(host, args, timeoutMs, signal);
}

async function apiCliRaw(
  host: RunningHost,
  args: readonly string[],
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<CliResult> {
  return await new Promise<CliResult>((resolveResult) => {
    const child = spawn(host.bin, args, {
      cwd: host.root,
      env: host.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let cancelled = false;
    let settled = false;
    const onAbort = () => {
      cancelled = true;
      child.kill("SIGKILL");
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, Math.max(1, timeoutMs));
    child.stdout.on("data", (chunk: Buffer) => {
      if (stdout.length < OUTPUT_CAP_BYTES) stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderr.length < STDERR_CAP_BYTES) stderr += chunk.toString("utf8");
    });
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      resolveResult({ code, stdout, stderr, timedOut, cancelled });
    };
    if (signal?.aborted) onAbort();
    child.on("error", () => finish(-1));
    child.on("close", finish);
  });
}

async function cliText(host: RunningHost, args: readonly string[], timeoutMs: number): Promise<string> {
  const result = await apiCliRaw(host, args, timeoutMs);
  if (result.timedOut || result.code !== 0) return "";
  return result.stdout;
}

function parseJsonLoose(text: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    let last: unknown = null;
    for (const line of trimmed.split("\n")) {
      try { last = JSON.parse(line.trim()); } catch { /* ignore non-JSON CLI noise */ }
    }
    return last;
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function dataRecord(value: unknown): Record<string, unknown> | null {
  const direct = asRecord(value);
  if (!direct) return null;
  return asRecord(direct["data"]) ?? direct;
}

async function realpathIfPresent(path: string): Promise<string> {
  return await realpath(path).catch(() => resolve(path));
}

function modelRefExact(value: unknown): boolean {
  const record = asRecord(value);
  return record !== null && record["providerID"] === B6_MODEL.providerID &&
    record["id"] === B6_MODEL.id && record["variant"] === B6_MODEL.variant;
}

function remaining(deadline: number): number {
  return Math.max(1, deadline - Date.now());
}

async function abortablePause(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  await new Promise<void>((resolvePause) => {
    const timer = setTimeout(done, ms);
    const onAbort = () => done();
    signal?.addEventListener("abort", onAbort, { once: true });
    function done(): void {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      resolvePause();
    }
  });
}

function parsedResultLabel<T>(role: B6CallRole, answer: T): B6CallObservation["parsedResult"] {
  if (role === "author") return "candidate-valid";
  if (role === "adapter-trigger") return "adapter-triggered";
  if (role === "reviewer" && (answer === "APPROVE" || answer === "REJECT")) return answer as "APPROVE" | "REJECT";
  if (role === "worker-intent" && (answer === "ADVANCE" || answer === "WAIT")) return answer as "ADVANCE" | "WAIT";
  return null;
}

function safeFailureCode(error: unknown): string {
  if (error && typeof error === "object" && "code" in error && typeof error.code === "string") return error.code.slice(0, 80);
  return error instanceof Error ? error.name.slice(0, 80) : "unknown";
}

function unavailableUsage(reason: string): B6ContextUsage {
  return {
    source: "host-context-api",
    status: "unavailable",
    tokens: null,
    costUsd: null,
    assistantRecords: 0,
    unavailableReason: reason,
  };
}

function hashSession(nonce: string, sessionID: string): string {
  return `sha256:${digestB6(`self-kernel-b6:${nonce}:${sessionID}`)}`;
}
