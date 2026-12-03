/** Exploration only: actual host compaction invocation, never a scored pass. */
import { pathToFileURL } from "node:url";
import { join } from "node:path";
import { fresh, isolate, sdkDep, dep, record, removeOwned, sources } from "./common.ts";

const directory = await fresh("compaction-exploration");
await isolate(directory);
const paths = ["experiments/phase2/common.ts", "experiments/phase2/explore-compaction.ts"];
const source = await sources(paths);
const outcomes: unknown[] = [];
try {
  const { Plugin } = await import(pathToFileURL(sdkDep("@opencode/plugin/dist/promise/index.js")).href);
  const { OpenCode } = await import(pathToFileURL(sdkDep("@opencode/sdk/dist/index.js")).href);
  const compaction = await import(pathToFileURL(dep("dist/core/compaction/compaction.js")).href);
  const ai = await import("@earendil-works/pi-ai");
  const calls: unknown[] = [];
  const hooks: unknown[] = [];
  const provider = "phase2-fixture";
  const model = { providerID: provider, id: "scripted" };
  const cost = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 };
  const instance = await OpenCode.create({
    database: { path: ":memory:" }, models: { fetch: false, snapshot: false },
    config: { directory, project: false, claude: false, content: JSON.stringify({
      model: `${provider}/scripted`, providers: { [provider]: {
        package: "@opencode/ai/providers/openai-compatible", env: ["SELF_FIXTURE_PROVIDER_CREDENTIAL"],
        settings: { baseURL: "https://phase2-fixture.invalid/v1" },
        models: { scripted: { name: "Fixture only", capabilities: { tools: false }, limit: { context: 200000, output: 512 } } },
      } },
    }) },
    plugins: [Plugin.define({ id: "phase2.compaction-exploration", async setup(ctx: any) {
      await ctx.session.hook("compaction", async (event: any) => {
        hooks.push({ roles: event.messages.map((m: any) => m.role),
          messageKeys: event.messages.map((m: any) => Object.keys(m)), systemCount: event.system.length });
        const messages = event.messages.map((m: any) => ({
          role: m.role === "tool" ? "toolResult" : m.role,
          content: m.content.filter((p: any) => p.type === "text").map((p: any) => ({ type: "text", text: p.text })),
          timestamp: 1,
        }));
        const result = await compaction.generateSummaryWithUsage(messages,
          { id: "scripted", provider, api: "fixture", reasoning: false, contextWindow: 200000, maxTokens: 512 },
          undefined, "fixture", undefined, undefined, undefined, undefined, undefined,
          (_model: any, context: any) => {
            calls.push({ kind: "upstream-summary-provider", roles: context.messages.map((m: any) => m.role),
              containsOldMarker: JSON.stringify(context).includes("OLD_MARKER") });
            const stream = ai.createAssistantMessageEventStream();
            stream.push({ type: "done", reason: "stop", message: { role: "assistant",
              content: [{ type: "text", text: "## Goal\nUpstream Pi summary marker\n## Next Steps\nContinue" }],
              api: "fixture", provider, model: "scripted", stopReason: "stop", timestamp: 1,
              usage: { input: 20, output: 10, cacheRead: 0, cacheWrite: 0, totalTokens: 30, cost } } });
            return stream;
          });
        event.result = { summary: result.text, metadata: { phase2Donor: "pi-summary-1.7.0" } };
      });
    } })],
    fetch: async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      if (request.url !== "https://phase2-fixture.invalid/v1/chat/completions") throw new Error("non-fixture network refused");
      const body = await request.json() as any;
      calls.push({ kind: "host-provider", model: body.model, containsSummary: JSON.stringify(body).includes("Upstream Pi summary marker") });
      const chunks = [
        { choices: [{ index: 0, delta: { role: "assistant", content: "Fixture answer" }, finish_reason: null }] },
        { choices: [{ index: 0, delta: {}, finish_reason: "stop" }] },
      ].map(value => `data: ${JSON.stringify({ id: "p2", object: "chat.completion.chunk", created: 1, model: "scripted", ...value })}\n\n`);
      return new Response(chunks.join("") + "data: [DONE]\n\n", { headers: { "content-type": "text/event-stream" } });
    },
  });
  try {
    await instance.model.list();
    const session = await instance.sessions.create({ title: "Phase 2 exploratory fixture", model, location: { directory } });
    for (const text of ["OLD_MARKER " + "old history ".repeat(9000), "RECENT_MARKER " + "recent ".repeat(1000)]) {
      await instance.sessions.prompt({ sessionID: session.id, text });
      await instance.sessions.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(20000) });
    }
    await instance.sessions.compact({ sessionID: session.id });
    await instance.sessions.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(20000) });
    const context = await instance.sessions.context({ sessionID: session.id });
    await instance.sessions.prompt({ sessionID: session.id, text: "AFTER_COMPACTION" });
    await instance.sessions.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(20000) });
    outcomes.push({ host: "opencode-native-sdk-2.4.3", hooks, calls,
      storedContextTypes: context.map((m: any) => m.type),
      storedContainsDonorSummary: JSON.stringify(context).includes("Upstream Pi summary marker") });
  } finally { await instance.close(); }
} catch (error) {
  outcomes.push({ status: "exploration-error", error: error instanceof Error ? error.message : String(error),
    stack: error instanceof Error ? error.stack?.split("\n").slice(0, 5) : undefined });
} finally {
  await record("compaction-exploration-01.json", { classification: "unscored-exploration", source, outcomes,
    paidCalls: 0, realInferenceCalls: 0 });
  await removeOwned(directory);
}
