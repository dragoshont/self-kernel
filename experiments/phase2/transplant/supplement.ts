/** Native Pi default-control probes for capabilities outside the transplanted summary-only seam. */
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { baselineDigest, dep, fresh, isolate, jsonHash, record, removeOwned, treeSources } from "../common.ts";
import { directSummary } from "./direct.ts";
import { piSummaryService } from "./contract-adapter.ts";
import { assertion, cleanError, cost, donorModel, observe, OLD, RECENT, summaryStream, usage } from "./support.ts";
const directory=await fresh("transplant-supplement");await isolate(directory);
globalThis.fetch=async()=>{throw new Error("Supplement network disabled");};
const donor=await import(pathToFileURL(dep("dist/core/compaction/compaction.js")).href);
const ai=await import("@earendil-works/pi-ai");
const pi=await import(pathToFileURL(dep("dist/index.js")).href);
const outcomes:any[]=[];
try{
  const boundary={enabled:true,reserveTokens:1024,keepRecentTokens:1000};
  const threshold=[8975,8976,8977].map(tokens=>({tokens,trigger:donor.shouldCompact(tokens,10000,boundary)}));
  outcomes.push({family:["F03"],scope:"Pi pure threshold control only, no target parity",status:"PASS",threshold,
    checks:[assertion("strict_greater_than_threshold",threshold.map(x=>x.trigger).join(",")==="false,false,true")]});
  for(const control of ["splitAndFiles","cancelBeforeHook","knownCustom"]){
    const cwd=join(directory,control);await mkdir(cwd,{recursive:true});
    const manager=pi.SessionManager.inMemory(cwd),captures:any[]=[],hostRequests:any[]=[],preparations:any[]=[],events:any[]=[];
    const msg=(role:string,text:string)=>({role,content:[{type:"text",text}],timestamp:1});
    const answer=(content:any[])=>({role:"assistant" as const,content,api:donorModel.api,provider:donorModel.provider,model:donorModel.id,
      stopReason:"stop" as const,timestamp:1,usage});
    manager.appendMessage(msg("user",OLD));
    if(control==="splitAndFiles"){
      for(const [id,name,path] of [["read1","read","read-only.txt"],["read2","read","modified.txt"],["edit1","edit","modified.txt"]]){
        manager.appendMessage(answer([{type:"toolCall",id,name,arguments:{path}}]));
        manager.appendMessage({role:"toolResult",toolCallId:id,toolName:name,content:[{type:"text",text:`Fixture ${name} receipt`}],isError:false,timestamp:1});
      }
      manager.appendMessage(msg("user","SPLIT_PREFIX_REQUEST"));
      manager.appendMessage(answer([{type:"text",text:"RETAINED_TURN_TAIL "+"tail ".repeat(2000)}]));
    }else{
      if(control==="knownCustom")manager.appendCustomMessageEntry("fixture-custom","CUSTOM_KNOWN_MARKER",false,{fixture:true});
      manager.appendMessage(answer([{type:"text",text:"Fixture old answer"}]));
      manager.appendMessage(msg("user",RECENT));
      manager.appendMessage(answer([{type:"text",text:"Fixture recent answer"}]));
    }
    const runtime=await pi.ModelRuntime.create({authPath:join(cwd,"auth.json"),modelsPath:null,modelsStorePath:join(cwd,"models.sqlite"),refreshOnCreate:false});
    runtime.registerProvider(donorModel.provider,{api:donorModel.api,baseUrl:donorModel.baseUrl,apiKey:"fixture",
      models:[{id:donorModel.id,name:donorModel.name,input:["text"],reasoning:false,contextWindow:200000,maxTokens:512,cost}],
      streamSimple(model:any,context:any,options:any){
        if(JSON.stringify(context).includes("You are a context summarization assistant"))return summaryStream(ai,`${control}_${captures.length}`,"normal",captures)!(model,context,options);
        hostRequests.push({raw:structuredClone(context),...observe(context)});
        const stream=ai.createAssistantMessageEventStream();stream.push({type:"done",reason:"stop",message:answer([{type:"text",text:"Fixture answer"}])});return stream;
      }});
    const settings=pi.SettingsManager.inMemory({compaction:{enabled:false,reserveTokens:1024,keepRecentTokens:1000},retry:{enabled:false,maxRetries:0},cacheWarming:"off"});
    const loader=new pi.DefaultResourceLoader({cwd,agentDir:cwd,settingsManager:settings,noSkills:true,noContextFiles:true,noPromptTemplates:true,noThemes:true,
      extensionFactories:[(api:any)=>api.on("session_before_compact",(event:any)=>{
        const p=event.preparation;preparations.push({isSplitTurn:p.isSplitTurn,history:observe({messages:p.messagesToSummarize}),prefix:observe({messages:p.turnPrefixMessages})});
        return control==="cancelBeforeHook"?{cancel:true}:undefined;
      })]});
    let session:any,error:string|undefined,result:any;
    try{
      await loader.reload();({session}=await pi.createAgentSession({cwd,agentDir:cwd,modelRuntime:runtime,model:runtime.getModel(donorModel.provider,donorModel.id),
        resourceLoader:loader,settingsManager:settings,sessionManager:manager,tools:[]}));
      session.subscribe((event:any)=>{if(event.type.startsWith("compaction"))events.push(event);});
      try{result=await session.compact();}catch(e){error=cleanError(e);}
      const stored=manager.getEntries().filter((e:any)=>e.type==="compaction");
      await session.prompt("AFTER_NATIVE_CONTROL");
      const checks=control==="splitAndFiles"?[
        assertion("native_preparation_split",preparations[0]?.isSplitTurn===true),
        assertion("native_two_summary_calls",captures.length===2),
        assertion("native_split_summary_committed",stored.some((s:any)=>s.summary.includes("Turn Context (split turn)"))),
        assertion("native_file_tracking",JSON.stringify(result?.details)===JSON.stringify({readFiles:["read-only.txt"],modifiedFiles:["modified.txt"]})),
        assertion("native_merged_usage",result?.usage.totalTokens===106),
        assertion("native_next_provider_context",hostRequests.some(c=>c.donorSummary&&JSON.stringify(c.raw).includes("<modified-files>"))),
      ]:control==="cancelBeforeHook"?[
        assertion("native_hook_cancel_prevents_provider",captures.length===0),assertion("native_hook_cancel_no_commit",stored.length===0),
      ]:[assertion("native_known_custom_serialized",captures.some(c=>JSON.stringify(c.raw).includes("CUSTOM_KNOWN_MARKER"))),
        assertion("native_known_custom_summary_committed",stored.length===1)];
      outcomes.push({control,family:control==="splitAndFiles"?["F06","F09"]:control==="knownCustom"?["F10"]:["F14"],
        scope:"Actual native Pi AgentSession default compact except explicit cancel hook; seeded via public SessionManager APIs, not real filesystem tool effects",
        status:checks.every(c=>c.pass)?"PASS":"FAIL",checks,error,result,preparations,summaryProviderRequests:captures,hostRequests,storedCompactions:stored,events});
    }catch(e){outcomes.push({control,status:"BLOCKED",error:cleanError(e)});}
    finally{session?.dispose();await runtime.close?.();}
  }
  for(const arm of ["direct","contract"]){
    const captures:any[]=[],messages=[{role:"custom",customType:"fixture",content:"CUSTOM_KNOWN_MARKER",timestamp:1},
      {role:"unrecognized-fixture-role",content:[{type:"text",text:"UNKNOWN_ROLE_MARKER"}],timestamp:1}];
    const stream=summaryStream(ai,`custom_${arm}`,"normal",captures);
    const result=arm==="direct"?await directSummary(donor,messages,donorModel,stream):await piSummaryService(donor,donorModel,stream).summarize({messages:messages as any});
    outcomes.push({family:["F10"],arm,status:"PARTIAL",scope:"Standalone donor supplement, not target host usage; TS contract excludes custom/unknown roles but runtime cast tests donor behavior",
      knownCustomSerialized:JSON.stringify(captures).includes("CUSTOM_KNOWN_MARKER"),unknownRoleSilentlyOmitted:!JSON.stringify(captures).includes("UNKNOWN_ROLE_MARKER"),captures,result});
  }
}finally{
  const source=await treeSources(new URL(".",import.meta.url).pathname);
  await record("transplant-supplement-01.json",{classification:"scored-native-controls-and-explicit-supplemental-unit-probes",baselineDigest,
    command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/supplement.ts",source,phase2SourceDigest:jsonHash(Object.fromEntries(Object.entries(source).sort())),
    realInferenceCalls:0,paidAPICalls:0,outcomes});await removeOwned(directory);
}
