/** Small optional common contract. No Self-Kernel dependency or policy.review. */
export type SummaryPart = { type: "text"; text: string } |
  { type: "toolCall"; id: string; name: string; arguments: Record<string, unknown> };
export interface SummaryTurn {
  role: "user" | "assistant" | "toolResult";
  content: SummaryPart[];
  timestamp: number;
  toolCallId?: string;
  toolName?: string;
  isError?: boolean;
}
export interface SummaryUsage {
  input: number; output: number; cacheRead: number; cacheWrite: number; totalTokens: number;
  cost: { input: number; output: number; cacheRead: number; cacheWrite: number; total: number };
}
export interface SummaryRequest {
  messages: SummaryTurn[];
  signal?: AbortSignal;
  previousSummary?: string;
  instructions?: string;
}
export interface SummaryResult { text: string; usage: SummaryUsage }
export interface SummaryService { summarize(request: SummaryRequest): Promise<SummaryResult> }
