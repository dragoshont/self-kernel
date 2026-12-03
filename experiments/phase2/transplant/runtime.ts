import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath,pathToFileURL } from "node:url";
import { baselineDigest,dep,fresh,isolate,jsonHash,record,removeOwned,root,treeSources } from "../common.ts";
import { donorModel,summaryStream } from "./support.ts";
const directory=await fresh("transplant-runtime");await isolate(directory);
globalThis.fetch=async()=>{throw new Error("Runtime fixture network disabled");};
const startedAt=new Date().toISOString(),outcomes:any[]=[],run=promisify(execFile);
try{
  const donor=await import(pathToFileURL(dep("dist/core/compaction/compaction.js")).href),ai=await import("@earendil-works/pi-ai");
  const {directSummary}=await import("./direct.ts"),{piSummaryService}=await import("./contract-adapter.ts");
  const messages=[{role:"user",content:[{type:"text",text:"Deterministic runtime fixture"}],timestamp:1}];
  const samples:Record<string,number[]>={direct:[],contract:[]},resultHashes:Record<string,string[]>={direct:[],contract:[]};
  for(let i=-1;i<20;i++){
    for(const arm of i%2?["contract","direct"]:["direct","contract"]){
      const captures:any[]=[],stream=summaryStream(ai,"runtime","normal",captures),start=performance.now();
      const result=arm==="direct"?await directSummary(donor,messages,donorModel,stream):await piSummaryService(donor,donorModel,stream).summarize({messages:messages as any});
      const ms=performance.now()-start;
      if(i>=0){samples[arm]!.push(ms);resultHashes[arm]!.push(jsonHash(result));}
    }
  }
  const cold:any[]=[];
  for(let i=0;i<5;i++)for(const arm of i%2?["contract","direct"]:["direct","contract"]){
    const start=performance.now();
    try{
      const output=await run(process.execPath,["--import","tsx",fileURLToPath(new URL("./runtime-worker.ts",import.meta.url)),arm],
        {cwd:root,env:{...process.env,TSX_DISABLE_CACHE:"1"},timeout:20000,maxBuffer:1024*1024});
      cold.push({index:i,...JSON.parse(output.stdout.trim()),outerProcessWallMs:performance.now()-start,stderr:output.stderr});
    }catch(error){cold.push({index:i,arm,status:"FAIL",error:error instanceof Error?error.message:String(error),outerProcessWallMs:performance.now()-start});}
  }
  const stats=(values:number[])=>{const sorted=[...values].sort((a,b)=>a-b);const mid=Math.floor(sorted.length/2);const median=sorted.length%2?sorted[mid]:(sorted[mid-1]!+sorted[mid]!)/2;return {n:values.length,min:sorted[0],median,max:sorted.at(-1),mean:values.reduce((a,b)=>a+b,0)/values.length};};
  outcomes.push({warm:{samplesMs:samples,stats:{direct:stats(samples.direct!),contract:stats(samples.contract!)},resultHashes},cold,
    coldStats:Object.fromEntries(["direct","contract"].map(arm=>[arm,stats(cold.filter(c=>c.arm===arm&&c.invocationMs!==undefined).map(c=>c.invocationMs))])),
    equalFunctionalResults:new Set([...resultHashes.direct!,...resultHashes.contract!,...cold.filter(c=>c.text).map(({text,usage})=>jsonHash({text,usage}))]).size===1});
}finally{
  const source=await treeSources(new URL(".",import.meta.url).pathname);
  await record("reuse-runtime-01.json",{classification:"descriptive-scripted-runtime-overhead",baselineDigest,startedAt,endedAt:new Date().toISOString(),
    command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/runtime.ts",source,phase2SourceDigest:jsonHash(Object.fromEntries(Object.entries(source).sort())),
    scope:"Summary-generation invocation only; NOT whole-host compaction latency. Warm20 after one excluded prime per arm, alternating order. Cold5 per arm in fresh sequential processes; raw import, invocation and outer wall times separately retained.",
    inferenceCalls:0,limitations:["No statistical/causal development-time or latency advantage claim","Single machine and deterministic short fixture","Fixture observation overhead common to both arms","Warm module graph shared; cold tsx startup and OS caches are not cold hardware caches"],outcomes});
  await removeOwned(directory);
}
