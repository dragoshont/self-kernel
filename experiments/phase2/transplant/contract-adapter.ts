import type { SummaryService } from "./contract.ts";

/** Donor-specific positional API is contained here, not in the common contract. */
export function piSummaryService(donor: any, model: any, stream: any): SummaryService {
  return {
    async summarize(request) {
      if (!stream) throw new Error("Required summary service unavailable");
      return donor.generateSummaryWithUsage(request.messages, model, undefined, "fixture", undefined,
        request.signal, request.instructions, request.previousSummary, undefined, stream,
        undefined, { enabled: false, maxRetries: 0 });
    },
  };
}
