/** Independent offline checks of recorded requests and committed state, not their check booleans. */
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { baselineDigest,evidenceRoot,hash,jsonHash,record } from "../common.ts";
import { assertion,LONG_TOOL } from "./support.ts";
export const selected={
  pi:{direct:"transplant-pi-direct-original-03.json",contract:"transplant-pi-contract-original-02.json",
    shortDirect:"transplant-pi-direct-original-04.json",shortContract:"transplant-pi-contract-original-03.json"},
  opencode:{direct:"transplant-opencode-direct-original-02.json",contract:"transplant-opencode-contract-original-01.json",
    shortDirect:"transplant-opencode-direct-original-03.json",shortContract:"transplant-opencode-contract-original-02.json"},
};
export const promptText=(capture:any)=>(capture?.raw?.messages??[]).flatMap((m:any)=>typeof m.content==="string"?[m.content]:m.content?.filter((p:any)=>p.type==="text").map((p:any)=>p.text)??[]).join("\n");
const completed=(row:any)=>row.storedCompactions?.filter((c:any)=>c.status===undefined||c.status==="completed")??[];
export async function replay(){
  const inputs:Record<string,string>={},outcomes:any[]=[],functional:any={};
  const load=async(name:string)=>{const bytes=await readFile(`${evidenceRoot}/${name}`);inputs[name]=hash(bytes);return JSON.parse(bytes.toString());};
  for(const host of ["pi","opencode"] as const){
    functional[host]={};
    for(const arm of ["direct","contract"] as const){
      const name=selected[host][arm],r=await load(name),rows=r.result.outcomes;
      const extra=await load(selected[host][arm==="direct"?"shortDirect":"shortContract"]);
      const by=Object.fromEntries([...rows,...extra.result.outcomes].map((c:any)=>[c.id,c]));
      const normal=by.normal,tool=by.tool,long=by.long,prior=by.prior;
      const longPrompt=promptText(long.donorCaptures[0]);
      const match=/\[Tool result\]: ([\s\S]*?)\n\n\[\.\.\. (\d+) more characters truncated\]/u.exec(longPrompt);
      const checks=[
        assertion("normal_summary_stored",completed(normal).some((c:any)=>c.summary?.includes("DONOR_SUMMARY_normal"))),
        assertion("normal_next_actual_request",normal.nextProviderRequests.some((c:any)=>JSON.stringify(c.raw).includes("DONOR_SUMMARY_normal"))),
        assertion("normal_donor_received_old_history",promptText(normal.donorCaptures[0]).includes("OLD_MARKER")),
        assertion("tool_call_and_result_in_actual_summary_request",promptText(tool.donorCaptures[0]).includes('[Assistant tool calls]: phase2_marker(path="fixture.txt")')&&promptText(tool.donorCaptures[0]).includes("[Tool result]: TOOL_HEAD|short result")),
        assertion("original_long_cap_exactly_2000",match?.[1]?.length===2000),
        assertion("original_long_truncation_count_exact",Number(match?.[2])===LONG_TOOL.length-2000),
        assertion("prior_summary_in_next_compaction_request",prior.donorCaptures.length>=2&&promptText(prior.donorCaptures.at(-1)).includes("DONOR_SUMMARY_prior")),
        assertion("second_summary_next_actual_request",prior.nextProviderRequests.some((c:any)=>JSON.stringify(c.raw).includes("DONOR_SUMMARY_prior_second"))),
        ...["short","shortNonempty"].map(id=>assertion(`${id}_no_donor_or_commit`,by[id].donorCaptures.length===0&&completed(by[id]).length===0)),
        ...["error","length","toolCall","unavailable"].map(id=>assertion(`${id}_no_completed_compaction`,completed(by[id]).length===0)),
        assertion("missing_service_not_called",by.unavailable.donorCaptures.length===0&&by.unavailable.donorErrors.includes("Required summary service unavailable")),
        assertion("native_usage_committed",completed(normal).some((c:any)=>host==="pi"?c.usage?.totalTokens===53:
          c.tokens?.input===37&&c.tokens?.output===11&&c.tokens?.cache?.read===2&&c.tokens?.cache?.write===3)),
      ];
      const gaps={emptySummaryCommitted:completed(by.empty).some((c:any)=>c.summary===""),
        injectedPreAbortedSummaryCommitted:completed(by.cancelBefore).length>0,
        injectedDuringAbortSummaryCommitted:completed(by.cancelDuring).length>0,
        previousSummaryUpdateTags:promptText(prior.donorCaptures.at(-1)).includes("<previous-summary>"),
        targetHookHasSignal:host==="opencode"?normal.hooks?.[0]?.hasNativeSignal:undefined};
      functional[host][arm]=Object.fromEntries(Object.entries(by).map(([id,row]:[string,any])=>[id,{
        outcome:row.status,summaryPrompts:row.donorCaptures.map(promptText),
        committedSummaries:completed(row).map((c:any)=>c.summary),
        nextSeesSummary:row.nextProviderRequests?.some((c:any)=>JSON.stringify(c.raw).includes("DONOR_SUMMARY_")),
      }]));
      outcomes.push({host,arm,status:checks.every(c=>c.pass)?"PASS":"FAIL",checks,gaps,
        caseStatuses:rows.map((c:any)=>({id:c.id,status:c.status})),shortNonemptyStatus:by.shortNonempty.status,
        rawHashScope:"Original capture hashes precede common.ts path sanitization. These replay hashes bind exact sanitized bytes; semantic markers are independently rechecked.",
        sanitizedRawHashes:{normalSummary:jsonHash(normal.donorCaptures[0].raw),normalNextRequest:jsonHash(normal.nextProviderRequests[0].raw)}});
    }
    const checks=[assertion("same_required_functional_observations_including_failures",JSON.stringify(functional[host].direct)===JSON.stringify(functional[host].contract))];
    outcomes.push({host,scope:"direct vs contract functional equivalence",status:checks.every(c=>c.pass)?"PASS":"FAIL",checks,
      directHash:jsonHash(functional[host].direct),contractHash:jsonHash(functional[host].contract)});
  }
  const maintenance=await load("reuse-maintenance-01.json"),interrupt=await load("transplant-native-interrupt-01.json"),supplement=await load("transplant-supplement-01.json");
  return {classification:"offline-independent-semantic-replay",baselineDigest,inputs,outcomes,
    explicitLimitations:["A PASS here verifies the narrower required summary-hook observations, not all sixteen family capabilities","Expected/retained cancellation and empty-summary gaps are reported, not converted into functional passes","Native Pi/OpenCode cut policies and previous-summary protocol differ","No model summary-quality or installed-CLI claim"],
    nativeInterruptOutcomes:interrupt.outcomes.map((c:any)=>({arm:c.arm,status:c.status,autoDonorCancellation:c.signalAbortedBeforeFixtureRelease,hookSignal:c.hookHasSignal})),
    supplementOutcomes:supplement.outcomes.map((c:any)=>({control:c.control,family:c.family,arm:c.arm,status:c.status})),
    maintenanceOutcomes:maintenance.outcomes.map((c:any)=>({host:c.host,arm:c.arm,status:c.status})),
    requiredCheckCount:outcomes.reduce((n,c)=>n+c.checks.length,0),requiredCheckPassCount:outcomes.reduce((n,c)=>n+c.checks.filter((a:any)=>a.pass).length,0)};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  await record(`transplant-replay-${process.argv[2]??"01"}.json`,await replay());
}
