import { pathToFileURL } from "node:url";
import { sdkDep } from "../common.ts";
import { hostCases } from "./cases.ts";
import { invoke, type Arm } from "./invoke.ts";
import { openCodeToPi } from "./projection.ts";
import { assertion, cleanError, fixtureResponse, LONG_TOOL, observe, OLD, RECENT, safeCaptures, summaryMarker, summaryStream } from "./support.ts";

export async function runOpenCode(directory: string, arm: Arm, donor: any, ai: any, subset?: string[]) {
  const {Plugin}=await import(pathToFileURL(sdkDep("@opencode/plugin/dist/promise/index.js")).href);
  const {OpenCode}=await import(pathToFileURL(sdkDep("@opencode/sdk/dist/index.js")).href);
  const provider="phase2-summary",model={providerID:provider,id:"scripted"};
  const outcomes: any[]=[],hostCaptures: any[]=[];
  let active: any;
  const instance=await OpenCode.create({database:{path:":memory:"},models:{fetch:false,snapshot:false},
    config:{directory,project:false,claude:false,content:JSON.stringify({model:`${provider}/scripted`,providers:{[provider]:{
      package:"@opencode/ai/providers/openai-compatible",env:["SELF_FIXTURE_PROVIDER_CREDENTIAL"],
      settings:{baseURL:"https://phase2-fixture.invalid/v1"},models:{scripted:{name:"Scripted fixture only",
        capabilities:{tools:true},limit:{context:200000,output:512}}}}}})},
    plugins:[Plugin.define({id:`phase2.transplant-${arm}`,async setup(ctx: any) {
      await ctx.session.hook("compaction",async(event: any)=>{
        if (!active) throw new Error("Compaction outside fixture case");
        active.hooks.push({ ...observe({messages:event.messages}),messageKeys:event.messages.map((m: any)=>Object.keys(m)),
          hasNativeSignal:"signal" in event,raw:structuredClone(event.messages) });
        try {
          const result=await invoke(arm,donor,openCodeToPi(event.messages),
            summaryStream(ai,active.currentID,active.scenario.mode,active.donorCaptures,()=>{
              if (!active.scenario.cancelBefore) queueMicrotask(()=>active.controller.abort());
            }),{signal:active.controller.signal});
          event.result={summary:result.text,metadata:{scope:"pi-summary-generation-1.7.0",arm},
            tokens:{input:result.usage.input,output:result.usage.output,reasoning:0,
              cache:{read:result.usage.cacheRead,write:result.usage.cacheWrite}}};
        } catch(error) {active.donorErrors.push(cleanError(error));throw error;}
      });
      await ctx.tool.transform((editor: any)=>{
        editor.add({name:"phase2_marker",description:"Harmless in-memory fixture result",options:{codemode:false},
          input:{type:"object",properties:{path:{type:"string"}},required:["path"],additionalProperties:false},
          async execute() {return {content:active.scenario.tool==="long"?LONG_TOOL:"TOOL_HEAD|short result"};}});
      });
    }})],
    fetch:async(input: string|URL|Request,init?:RequestInit)=>{
      const request=new Request(input,init);
      if(request.url!=="https://phase2-fixture.invalid/v1/chat/completions") throw new Error("Non-fixture HTTP refused");
      const body=await request.json() as any;
      if(!active) throw new Error("Provider request outside fixture case");
      const capture={...observe(body),raw:body,caseID:active.scenario.id};hostCaptures.push(capture);active.hostCaptures.push(capture);
      const send=active.toolPending&&body.tools?.some((t: any)=>t.function?.name==="phase2_marker");
      if(send)active.toolPending=false;
      return fixtureResponse(send?{id:"call_fixture",name:"phase2_marker",input:{path:"fixture.txt"}}:undefined);
    }});
  try {
    await instance.model.list();
    for (const scenario of hostCases.filter(c=>!subset||subset.includes(c.id))) {
      active={scenario,currentID:scenario.id,toolPending:!!scenario.tool,controller:new AbortController(),
        donorCaptures:[],donorErrors:[],hostCaptures:[],hooks:[]};
      if(scenario.cancelBefore)active.controller.abort();
      const hostErrors: string[]=[],compactResults: any[]=[];
      let sessionID: string|undefined;
      try {
        const session=await instance.sessions.create({title:`Phase2 ${arm} ${scenario.id}`,model,location:{directory}});sessionID=session.id;
        const wait=()=>instance.sessions.wait({sessionID:session.id},{signal:AbortSignal.timeout(20000)});
        const prompt=async(text: string)=>{await instance.sessions.prompt({sessionID:session.id,text});await wait();};
        const compact=async()=>{try{compactResults.push(await instance.sessions.compact({sessionID:session.id}));await wait();}
          catch(error){hostErrors.push(cleanError(error));}};
        if(!scenario.short){await prompt(OLD);await prompt(RECENT);}
        else if(scenario.seedText)await prompt(scenario.seedText);
        await compact();
        let context=await instance.sessions.context({sessionID:session.id});
        if(scenario.repeat&&JSON.stringify(context).includes(summaryMarker(scenario.id))){
          active.currentID="prior_second";await prompt("SECOND_OLD_MARKER "+OLD);await prompt(RECENT);await compact();
          context=await instance.sessions.context({sessionID:session.id});
        }
        const stored=context.filter((m: any)=>m.type==="compaction");
        const nextIndex=active.hostCaptures.length;await prompt("AFTER_COMPACTION");const next=active.hostCaptures.slice(nextIndex);
        const shouldCommit=["normal","empty"].includes(scenario.mode)&&!scenario.short;
        const shouldReject=["error","length","toolCall","unavailable"].includes(scenario.mode);
        const marker=summaryMarker(scenario.repeat?"prior_second":scenario.id);
        const committed=stored.filter((m: any)=>JSON.stringify(m).includes("DONOR_SUMMARY_"));
        const checks=[
          assertion("native_compaction_hook_invoked",scenario.short?active.donorCaptures.length===0:active.donorCaptures.length>0||scenario.mode==="unavailable"),
          ...(shouldCommit?[assertion("stored_compaction",stored.length>0),
            assertion("next_provider_sees_committed_summary",scenario.mode==="empty"?stored.length>0:next.some((c: any)=>JSON.stringify(c.raw).includes(marker))),
            assertion("donor_usage_stored",stored.some((c: any)=>JSON.stringify(c).includes('"input":37')))]:[]),
          ...(shouldReject?[assertion("rejected_without_donor_summary_commit",committed.length===0),
            assertion("hook_error_observed",active.donorErrors.length>0)]:[]),
          ...(scenario.short?[assertion("too_small_has_no_commit",committed.length===0)]:[]),
          ...(scenario.tool?[assertion("serialized_tool_call",active.donorCaptures.some((c: any)=>c.toolCall)),
            assertion("serialized_tool_result",active.donorCaptures.some((c: any)=>c.toolResult)),
            assertion("serialized_result_head",active.donorCaptures.some((c: any)=>c.toolHead))]:[]),
          ...(scenario.tool==="long"?[assertion("long_result_truncated",active.donorCaptures.some((c: any)=>c.truncation&&!c.toolTail))]:[]),
          ...(scenario.repeat?[assertion("previous_summary_present",active.donorCaptures.length>=2&&active.donorCaptures.at(-1)?.donorSummary),
            assertion("second_summary_committed",stored.some((m: any)=>JSON.stringify(m).includes(marker)))]:[]),
          ...(scenario.mode==="abort"?[assertion("aborted_summary_not_committed",committed.length===0)]:[]),
        ];
        outcomes.push({id:scenario.id,family:scenario.family,status:checks.every(c=>c.pass)?"PASS":"FAIL",checks,
          hostErrors,donorErrors:active.donorErrors,hooks:active.hooks,donorCaptures:active.donorCaptures,
          hostCaptures:safeCaptures(active.hostCaptures),nextProviderRequests:next,storedCompactions:stored,
          contextObservation:observe({messages:context}),compactResults,
          emptyTextAccepted:scenario.mode==="empty"?stored.some((m: any)=>m.status==="completed"):undefined,
          cancellationNote:scenario.mode==="abort"?"OpenCode compaction hook exposes no AbortSignal; fixture-owned signal is supplemental, not native session interrupt proof":undefined});
      }catch(error){outcomes.push({id:scenario.id,family:scenario.family,status:"BLOCKED",error:cleanError(error),hostErrors,
        donorErrors:active.donorErrors,hooks:active.hooks,donorCaptures:safeCaptures(active.donorCaptures),hostCaptures:safeCaptures(active.hostCaptures)});}
    }
  }finally{await instance.close();active=undefined;}
  return {host:"OpenCode SDK 2.4.3 (not installed CLI)",arm,outcomes};
}
