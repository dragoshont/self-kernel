/** Independent acceptance replay plus in-process old-consumer isolation after v2 loads. */
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { baselineDigest,dep,evidenceRoot,fresh,hash,isolate,jsonHash,record,removeOwned,treeSources } from "../common.ts";
import { directSummary } from "./direct.ts";
import { piSummaryService } from "./contract-adapter.ts";
import { assertion,donorModel,LONG_TOOL,summaryStream } from "./support.ts";
const directory=await fresh("transplant-maintenance");await isolate(directory);
globalThis.fetch=async()=>{throw new Error("Maintenance fixture network disabled");};
const outcomes:any[]=[];
const extract=(capture:any)=>{
  const text=JSON.stringify(capture.raw).replaceAll("\\n","\n");
  const match=/\[Tool result\]: ([\s\S]*?)\n\n\[\.\.\. (\d+) more characters truncated\]/u.exec(text);
  const call=/\[Assistant tool calls\]: ([^\n]+)/u.exec(text)?.[1];
  return {prefixLength:match?.[1]?.length,truncatedChars:match?Number(match[2]):undefined,call,
    callBeforeResult:text.indexOf("[Assistant tool calls]")<text.indexOf("[Tool result]"),
    serializedCallIDPresent:text.includes("call_fixture"),promptHash:capture.hash};
};
try{
  for(const host of ["pi","opencode"])for(const arm of ["direct","contract"]){
    const reads=[];
    for(const [version,run] of [["v1","01"],["v2","01"],["v1","02"]]){
      const name=`transplant-${host}-${arm}-${version}-${run}.json`,bytes=await readFile(`${evidenceRoot}/${name}`),r=JSON.parse(bytes.toString());
      const row=r.result?.outcomes?.find((c:any)=>c.id==="long");
      reads.push({name,sha256:hash(bytes),version,run,status:row?.status,extracted:row?.donorCaptures?.[0]?extract(row.donorCaptures[0]):undefined,
        regressions:r.result?.outcomes?.map((c:any)=>({id:c.id,status:c.status})),elapsedMs:r.elapsedMs});
    }
    const [before,after,rollback]=reads;
    const checks=[assertion("v1_native_host_prefix_2000",before?.extracted?.prefixLength===2000),
      assertion("v2_native_host_prefix_1024",after?.extracted?.prefixLength===1024),
      assertion("v1_old_consumer_rollback_2000",rollback?.extracted?.prefixLength===2000),
      assertion("all_host_acceptance_rows_pass",reads.every(r=>r.status==="PASS"&&r.regressions?.every((c:any)=>c.status==="PASS"))),
      assertion("same_tool_call_representation",before?.extracted?.call===after?.extracted?.call&&before?.extracted?.call===rollback?.extracted?.call),
      assertion("tool_call_precedes_result",reads.every(r=>r.extracted?.callBeforeResult)),
      assertion("exact_truncation_count",reads.every(r=>r.extracted?.truncatedChars===LONG_TOOL.length-r.extracted?.prefixLength!))];
    outcomes.push({host,arm,status:checks.every(c=>c.pass)?"PASS":"FAIL",checks,reads,
      bindingLimitation:"Upstream summary serialization omits call IDs and result tool names. Update preserves the existing call-name/argument and ordered result representation, not stronger ID binding."});
  }
  const original=await import(pathToFileURL(dep("dist/core/compaction/compaction.js")).href),v1=await import("./staged/v1/compaction.js"),v2=await import("./staged/v2/compaction.js"),ai=await import("@earendil-works/pi-ai");
  const messages=[{role:"user",content:[{type:"text",text:"Summarize in-memory tool receipt"}],timestamp:1},
    {role:"assistant",content:[{type:"toolCall",id:"call_fixture",name:"phase2_marker",arguments:{path:"fixture.txt"}}],timestamp:1},
    {role:"toolResult",toolCallId:"call_fixture",toolName:"phase2_marker",content:[{type:"text",text:LONG_TOOL}],timestamp:1,isError:false}];
  for(const arm of ["direct","contract"]){
    const samples:any[]=[];
    for(const [version,donor] of [["v1-before",v1],["v2-new",v2],["v1-after-v2",v1],["original-after-v2",original]] as const){
      const captures:any[]=[],stream=summaryStream(ai,"isolation","normal",captures);
      const result=arm==="direct"?await directSummary(donor,messages,donorModel,stream):await piSummaryService(donor,donorModel,stream).summarize({messages:messages as any});
      samples.push({version,extracted:extract(captures[0]),result,capture:captures[0]});
    }
    const checks=[assertion("in_process_version_isolation",samples.map(s=>s.extracted.prefixLength).join(",")==="2000,1024,2000,2000")];
    outcomes.push({arm,scope:"Supplemental same-process donor imports after actual two-host probes",status:checks.every(c=>c.pass)?"PASS":"FAIL",checks,samples});
  }
}finally{
  const source=await treeSources(new URL(".",import.meta.url).pathname);
  await record("reuse-maintenance-01.json",{classification:"synthetic-update-maintenance-comparison",baselineDigest,source,phase2SourceDigest:jsonHash(Object.fromEntries(Object.entries(source).sort())),
    command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/maintenance.ts",event:"Frozen tool-result cap 2000->1024; same staged source update consumed by both hosts and both arms",
    consumerCodeEditsPerArm:0,donorBehaviorLinesChanged:1,sharedImportPlacementChanges:4,originalDependencyMutation:false,
    propagationConclusion:"Equal observed source-update propagation: both native/direct and contract consumers select the same changed donor. No incremental maintenance reduction observed.",
    inferenceCalls:0,outcomes});await removeOwned(directory);
}
