/** Strong native comparator: invoke the donor directly; no contract service. */
export async function directSummary(donor: any, messages: any[], model: any, stream: any,
  options: { signal?: AbortSignal; previousSummary?: string; instructions?: string } = {}) {
  if (!stream) throw new Error("Required summary service unavailable");
  return donor.generateSummaryWithUsage(messages, model, undefined, "fixture", undefined,
    options.signal, options.instructions, options.previousSummary, undefined, stream,
    undefined, { enabled: false, maxRetries: 0 });
}
