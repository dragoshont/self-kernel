/** Compile-only conformance cost, separate from runtime/host acceptance. */
import type { SummaryRequest, SummaryService, SummaryTurn } from "./contract.ts";
export const supported: SummaryRequest = {messages:[{role:"user",content:[{type:"text",text:"Fixture"}],timestamp:1}]};
// @ts-expect-error The frozen neutral contract does not promise custom-message semantics.
export const unsupportedRole: SummaryTurn = {role:"custom",content:[],timestamp:1};
// @ts-expect-error A mandatory transcript cannot be omitted.
export const missingTranscript: SummaryRequest = {};
// @ts-expect-error This is not a policy service or Self-Kernel authority object.
export const noPolicyService: SummaryService = {review:async()=>({effect:"allow"})};
