import assert from "node:assert/strict";
import { Plugin } from "@opencode/plugin";
import { Model } from "@opencode/schema/model";
import { OpenCode } from "@opencode/sdk";
import type { NativePermissionEvaluation } from "@self/module-opencode-adapter/native-bridge";
import pinnedGate from "../../packages/modules/opencode-adapter/src/pinned/opencode-plugin.js";

export const fixtureAction = "self_fixture_marker";
const toolName = "self_marker";
const model = { providerID: "self-fixture", id: "scripted" };

export interface NativeCase {
  id: string;
  resource: string;
  denied: boolean;
  message?: string;
  configuredDeny?: boolean;
}

interface NativeResult {
  id: string;
  actionId: string;
  tool: "completed" | "error";
  effectCount: number;
  permissionHookCalls: number;
  message?: string;
}

export async function runNativeToolCases(
  workspace: string,
  scenarios: readonly NativeCase[],
  evaluate?: (event: NativePermissionEvaluation) => Promise<void>,
): Promise<NativeResult[]> {
  const effects: string[] = [];
  const evaluated: string[] = [];
  const toolObservations: Array<Pick<NativeResult, "actionId" | "tool" | "message">> = [];
  let scheduled: { scenario: NativeCase; dispatched: boolean } | undefined;
  const plugin = Plugin.define({
    id: "self.native-marker-fixture",
    async setup(ctx) {
      async function register(handle: (event: NativePermissionEvaluation) => void | Promise<void>) {
        await ctx.permission.hook("evaluate", async (event) => {
          if (event.action !== fixtureAction) return;
          assert(event.source?.type === "tool", "expected a native tool call source");
          evaluated.push(event.source.id);
          await handle(event);
        });
      }
      if (evaluate) {
        await register(evaluate);
      } else {
        await pinnedGate.setup({
          permission: {
            async hook(_name, handler) {
              await register(async (event) => {
                const translated = { ...event, action: "bash" };
                await handler(translated);
                event.effect = translated.effect;
                event.message = translated.message;
              });
            },
          },
        });
      }
      await ctx.tool.hook("execute.after", (event) => {
        if (event.tool !== toolName) return;
        toolObservations.push({
          actionId: event.id,
          tool: event.status,
          ...(event.status === "error" ? { message: event.error.message } : {}),
        });
      });
      await ctx.tool.transform((editor) => {
        editor.add({
          name: toolName,
          description: "Record a harmless conformance marker",
          options: { codemode: false },
          input: {
            type: "object",
            properties: { resource: { type: "string" } },
            required: ["resource"],
            additionalProperties: false,
          },
          async execute(input, context) {
            const { resource } = input as { resource: string };
            await ctx.permission.assert({
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
              action: fixtureAction,
              resources: [resource],
            });
            effects.push(context.id);
            return { content: "Marker recorded" };
          },
        });
      });
    },
  });

  const instance = await OpenCode.create({
    ...fixtureOptions(workspace, model.id),
    plugins: [plugin],
    fetch: async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      if (request.url !== "https://fixture.invalid/v1/chat/completions") {
        throw new Error("outbound HTTP disabled for the fixture");
      }
      const body = await request.json() as { tools?: Array<{ function?: { name?: string } }> };
      const current = scheduled;
      assert(current, "unexpected model request outside a case");
      const sendTool = !current.dispatched && body.tools?.some((tool) => tool.function?.name === toolName);
      if (sendTool) current.dispatched = true;
      return scriptedResponse(sendTool ? current.scenario : undefined);
    },
  });

  try {
    // Model listing initializes the location plugins; wait for the session
    // itself to become idle rather than using a fixed sleep.
    await instance.model.list();
    const results: NativeResult[] = [];
    for (const scenario of scenarios) {
      const actionId = `call_${scenario.id}`;
      const session = await instance.sessions.create({
        title: "Conformance fixture",
        model,
        location: { directory: workspace },
        permissions: [{
          action: fixtureAction,
          resource: "*",
          effect: scenario.configuredDeny ? "deny" : "allow",
        }],
      });
      scheduled = { scenario, dispatched: false };
      await instance.sessions.prompt({ sessionID: session.id, text: "Run the scripted conformance marker." });
      await instance.sessions.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(12_000) });
      assert.equal(scheduled.dispatched, true, `${scenario.id}: model never requested the marker`);
      const observations = toolObservations.filter((item) => item.actionId === actionId);
      assert.equal(observations.length, 1, `${scenario.id}: expected exactly one native tool result`);
      const observation = observations[0]!;
      const effectCount = effects.filter((id) => id === actionId).length;
      const permissionHookCalls = evaluated.filter((id) => id === actionId).length;
      assert.equal(observation.tool, scenario.denied ? "error" : "completed", scenario.id);
      assert.equal(effectCount, scenario.denied ? 0 : 1, scenario.id);
      assert.equal(permissionHookCalls, scenario.configuredDeny ? 0 : 1, scenario.id);
      if (scenario.message !== undefined) assert.equal(observation.message, scenario.message, scenario.id);
      results.push({
        id: scenario.id,
        ...observation,
        // Persist only known fixture denial text, never errors containing
        // host-local paths or provider state.
        message: scenario.message === undefined ? undefined : observation.message,
        effectCount,
        permissionHookCalls,
      });
      scheduled = undefined;
    }
    assert.equal(toolObservations.length, scenarios.length, "unexpected marker tool results");
    return results;
  } finally {
    await instance.close();
  }
}

export async function runNativeSameProviderControl(workspace: string) {
  const selected = { providerID: model.providerID, id: "route-entry" };
  let candidateTransformed = false;
  const resolutions: Array<{ selected: string; resolved: string }> = [];
  const requestModels: string[] = [];
  const router = Plugin.define({
    id: "self.same-provider-route-fixture",
    async setup(ctx) {
      await ctx.model.transform((editor) => {
        editor.update(model.providerID, model.id, (draft) => {
          draft.limit.output = 128;
          candidateTransformed = true;
        });
      });
      await ctx.session.hook("experimental.model.resolve", (event) => {
        if (event.kind !== "generate" || event.model.id !== selected.id) return;
        resolutions.push({ selected: event.model.id, resolved: model.id });
        event.model = { providerID: event.model.providerID, id: Model.ID.make(model.id) };
      }, { providerID: model.providerID });
    },
  });
  const instance = await OpenCode.create({
    ...fixtureOptions(workspace, selected.id),
    plugins: [router],
    fetch: async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      if (request.url !== "https://fixture.invalid/v1/chat/completions") {
        throw new Error("outbound HTTP disabled for the fixture");
      }
      const body = await request.json() as { model: string };
      requestModels.push(body.model);
      return scriptedResponse(undefined);
    },
  });
  try {
    await instance.model.list();
    const session = await instance.sessions.create({
      title: "Same-provider resolve fixture", model: selected, location: { directory: workspace },
    });
    const response = await instance.sessions.generate(
      { sessionID: session.id, prompt: "Return the scripted response." },
      { signal: AbortSignal.timeout(12_000) },
    );
    assert.equal(response.text, "Done.");
    assert.equal(candidateTransformed, true);
    assert.deepEqual(resolutions, [{ selected: selected.id, resolved: model.id }]);
    assert.deepEqual(requestModels, [model.id]);
    return { providerId: model.providerID, candidateTransformed, resolutions, requestModels };
  } finally {
    await instance.close();
  }
}

function fixtureOptions(workspace: string, selectedModel: string): OpenCode.CreateOptions {
  const definition = {
    name: "Scripted model", capabilities: { tools: true }, limit: { context: 8192, output: 256 },
  };
  return {
    database: { path: ":memory:" },
    config: {
      directory: workspace,
      project: false,
      claude: false,
      content: JSON.stringify({
        model: `${model.providerID}/${selectedModel}`,
        providers: {
          [model.providerID]: {
            package: "@opencode/ai/providers/openai-compatible",
            env: ["SELF_FIXTURE_PROVIDER_CREDENTIAL"],
            settings: { baseURL: "https://fixture.invalid/v1" },
            models: { [model.id]: definition, "route-entry": definition },
          },
        },
      }),
    },
    models: { fetch: false, snapshot: false },
  };
}

function scriptedResponse(scenario: NativeCase | undefined): Response {
  const delta = scenario
    ? {
        tool_calls: [{
          index: 0,
          id: `call_${scenario.id}`,
          type: "function",
          function: { name: toolName, arguments: JSON.stringify({ resource: scenario.resource }) },
        }],
      }
    : { content: "Done." };
  const choices = [
    { index: 0, delta: { role: "assistant", ...delta }, finish_reason: null },
    { index: 0, delta: {}, finish_reason: scenario ? "tool_calls" : "stop" },
  ];
  const events = choices.map((choice) => `data: ${JSON.stringify({
    id: "fixture-chat", object: "chat.completion.chunk", created: 1, model: model.id, choices: [choice],
  })}\n\n`);
  return new Response(`${events.join("")}data: [DONE]\n\n`, {
    headers: { "content-type": "text/event-stream" },
  });
}
