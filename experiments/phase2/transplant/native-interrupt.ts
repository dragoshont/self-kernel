/** Actual OpenCode SDK interrupt, distinct from injected donor AbortSignal checks. */
import { pathToFileURL } from "node:url";
import { baselineDigest, dep, fresh, isolate, jsonHash, record, removeOwned, sdkDep, treeSources } from "../common.ts";
import { invoke } from "./invoke.ts";
import { openCodeToPi } from "./projection.ts";
import { assertion, cleanError, fixtureResponse, observe, OLD, RECENT, summaryStream } from "./support.ts";
const directory=await fresh("transplant-native-interrupt");await isolate(directory);
globalThis.fetch=async()=>{throw new Error("Global network disabled");};
const {Plugin}=await import(pathToFileURL(sdkDep("@opencode/plugin/dist/promise/index.js")).href);
const {OpenCode}=await import(pathToFileURL(sdkDep("@opencode/sdk/dist/index.js")).href);
const donor=await import(pathToFileURL(dep("dist/core/compaction/compaction.js")).href),ai=await import("@earendil-works/pi-ai");
const outcomes:any[]=[],model={providerID:"phase2-summary",id:"scripted"};
let active:any;
const instance=await OpenCode.create({database:{path:":memory:"},models:{fetch:false,snapshot:false},config:{directory,project:false,claude:false,
  content:JSON.stringify({model:"phase2-summary/scripted",providers:{"phase2-summary":{package:"@opencode/ai/providers/openai-compatible",env:["SELF_FIXTURE_PROVIDER_CREDENTIAL"],
    settings:{baseURL:"https://phase2-fixture.invalid/v1"},models:{scripted:{name:"Scripted",capabilities:{tools:false},limit:{context:200000,output:512}}}}}})},
  plugins:[Plugin.define({id:"phase2.native-interrupt",async setup(ctx:any){await ctx.session.hook("compaction",async(event:any)=>{
    active.hookHasSignal="signal" in event;
    const result=await invoke(active.arm,donor,openCodeToPi(event.messages),summaryStream(ai,"native_interrupt","abort",active.captures,active.started),{signal:active.controller.signal});
    active.donorEventuallyReturned=true;event.result={summary:result.text};
  });}})],fetch:async(input:any,init:any)=>{const request=new Request(input,init);if(request.url!=="https://phase2-fixture.invalid/v1/chat/completions")throw new Error("Non-fixture HTTP refused");
    const body=await request.json();active.requests.push({...observe(body),raw:body});return fixtureResponse();}});
try{
  await instance.model.list();
  for(const arm of ["direct","contract"] as const){
    let started:()=>void=()=>{};const hookStarted=new Promise<void>(resolve=>{started=resolve;});
    active={arm,started,controller:new AbortController(),captures:[],requests:[],donorEventuallyReturned:false};
    let error:string|undefined,interrupt:any,context:any[]=[];
    try{
      const session=await instance.sessions.create({title:`Native interrupt ${arm}`,model,location:{directory}});
      const wait=()=>instance.sessions.wait({sessionID:session.id},{signal:AbortSignal.timeout(10000)});
      for(const text of [OLD,RECENT]){await instance.sessions.prompt({sessionID:session.id,text});await wait();}
      await instance.sessions.compact({sessionID:session.id});
      await Promise.race([hookStarted,new Promise((_,reject)=>AbortSignal.timeout(10000).addEventListener("abort",()=>reject(new Error("Hook start deadline")),{once:true}))]);
      try{interrupt=await instance.sessions.interrupt({sessionID:session.id},{signal:AbortSignal.timeout(10000)});}
      finally{active.signalAbortedBeforeFixtureRelease=active.controller.signal.aborted;active.controller.abort();}
      await wait();context=await instance.sessions.context({sessionID:session.id});
      await instance.sessions.prompt({sessionID:session.id,text:"AFTER_NATIVE_INTERRUPT"});await wait();
    }catch(e){error=cleanError(e);active.controller.abort();}
    const committed=context.filter((m:any)=>m.type==="compaction"&&m.status==="completed");
    const checks=[assertion("native_interrupt_returned",!!interrupt),assertion("no_completed_summary_after_interrupt",committed.length===0),
      assertion("donor_was_running",active.captures.length===1)];
    outcomes.push({arm,status:error?"BLOCKED":checks.every(c=>c.pass)?"PASS":"FAIL",family:["F15"],checks,error,interrupt,
      hookHasSignal:active.hookHasSignal,signalAbortedBeforeFixtureRelease:active.signalAbortedBeforeFixtureRelease,
      donorEventuallyReturned:active.donorEventuallyReturned,donorCaptures:active.captures,hostRequests:active.requests,storedCompactions:context.filter((m:any)=>m.type==="compaction"),
      limitation:"Native session interrupt is observed separately. No automatic donor cancellation propagation is claimed; fixture releases its independent controller after native interrupt returns."});
  }
}finally{
  await instance.close();const source=await treeSources(new URL(".",import.meta.url).pathname);
  await record("transplant-native-interrupt-01.json",{classification:"actual-sdk-native-interrupt-control",baselineDigest,source,phase2SourceDigest:jsonHash(Object.fromEntries(Object.entries(source).sort())),
    command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/native-interrupt.ts",outcomes,realInferenceCalls:0});await removeOwned(directory);
}
