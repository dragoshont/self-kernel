import { directSummary } from "./direct.ts";
import { piSummaryService } from "./contract-adapter.ts";
import { donorModel } from "./support.ts";
export type Arm = "direct" | "contract" | "default";
export function invoke(arm: Arm, donor: any, messages: any[], stream: any, options: any) {
  return arm === "contract" ? piSummaryService(donor, donorModel, stream).summarize({messages,...options})
    : directSummary(donor,messages,donorModel,stream,options);
}
