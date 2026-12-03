import { jsonHash } from "../common.ts";
export const cost = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 };
export const usage = { input: 37, output: 11, cacheRead: 2, cacheWrite: 3, totalTokens: 53, cost };
export const donorModel = { id: "scripted", name: "Fixture summary only", provider: "phase2-summary", api: "phase2-scripted",
  baseUrl: "https://phase2-fixture.invalid/v1", input: ["text"], reasoning: false, contextWindow: 200000, maxTokens: 512, cost };
export const OLD = "OLD_MARKER " + "old history ".repeat(9000);
export const RECENT = "RECENT_MARKER " + "recent ".repeat(1000);
export const LONG_TOOL = "TOOL_HEAD|" + "x".repeat(1100) + "|BETWEEN_1024_2000|" + "y".repeat(2000) + "|TOOL_TAIL";
export const summaryMarker = (id: string) => `DONOR_SUMMARY_${id}`;
export type Mode = "normal" | "error" | "length" | "toolCall" | "empty" | "abort" | "unavailable";
export interface Observation { [key: string]: any }
export function observe(value: any): Observation {
  const text = JSON.stringify(value);
  return { hash: jsonHash(value), bytes: Buffer.byteLength(text), roles: value?.messages?.map((m: any) => m.role),
    old: text.includes("OLD_MARKER"), recent: text.includes("RECENT_MARKER"),
    donorSummary: text.includes("DONOR_SUMMARY_"), toolHead: text.includes("TOOL_HEAD|"),
    betweenCaps: text.includes("BETWEEN_1024_2000"), toolTail: text.includes("TOOL_TAIL"),
    truncation: /more characters truncated/u.test(text), toolCall: text.includes("[Assistant tool calls]"),
    toolResult: text.includes("[Tool result]"), priorTags: text.includes("<previous-summary>"),
    toolResultPrefix: text.includes("[Tool result]: ") ? text.split("[Tool result]: ")[1]?.slice(0, 120) : undefined };
}
export function summaryStream(ai: any, id: string, mode: Mode, captures: any[], abortStarted?: () => void) {
  if (mode === "unavailable") return undefined;
  return (_model: any, context: any, options: any) => {
    captures.push({ ...observe(context), cacheRetention: options?.cacheRetention,
      hasSignal: !!options?.signal, abortedAtEntry: !!options?.signal?.aborted,
      raw: context });
    const stream = ai.createAssistantMessageEventStream();
    const emit = (stopReason: string) => {
      const message = { role: "assistant",
        content: mode === "toolCall" ? [{ type: "toolCall", id: "forbidden", name: "not_a_tool", arguments: {} }]
          : [{ type: "text", text: mode === "empty" ? "" : `## Goal\n${summaryMarker(id)}\n## Next Steps\nContinue fixture` }],
        ...donorModel, model: donorModel.id, stopReason, timestamp: 1, usage,
        ...(stopReason === "error" ? {errorMessage:"Fixture summary provider error"} : {}) };
      stream.push(stopReason === "aborted" || stopReason === "error" ? {type:"error",reason:stopReason,error:message}
        : {type:"done",reason:stopReason,message});
    };
    if (mode === "abort") {
      if (options?.signal?.aborted) emit("aborted");
      else options?.signal?.addEventListener("abort", () => emit("aborted"), { once: true });
      abortStarted?.();
    } else emit(mode === "error" ? "error" : mode === "length" ? "length" : "stop");
    return stream;
  };
}
export function cleanError(error: unknown) { return error instanceof Error ? error.message : String(error); }
export function assertion(name: string, pass: boolean, detail?: unknown) { return {name, pass, ...(detail === undefined ? {} : {detail})}; }
export function safeCaptures(captures: any[]) { return captures.map(({raw, ...rest}) => rest); }
export function fixtureResponse(call?: { id: string; name: string; input: unknown }) {
  const delta = call ? { tool_calls: [{index:0,id:call.id,type:"function",function:{name:call.name,arguments:JSON.stringify(call.input)}}] }
    : { content: "Fixture answer" };
  const chunks = [
    { choices:[{ index:0,delta:{role:"assistant",...delta},finish_reason:null }] },
    { choices:[{ index:0,delta:{},finish_reason:call ? "tool_calls" : "stop" }] },
  ].map(value => `data: ${JSON.stringify({id:"phase2",object:"chat.completion.chunk",created:1,model:"scripted",...value})}\n\n`);
  return new Response(chunks.join("") + "data: [DONE]\n\n", {headers:{"content-type":"text/event-stream"}});
}
