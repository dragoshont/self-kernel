import { pathToFileURL } from "node:url";
import { dep, fresh, isolate, removeOwned } from "../common.ts";
import { donorModel, summaryStream } from "./support.ts";
const directory=await fresh("transplant-runtime-cold");await isolate(directory);
globalThis.fetch=async()=>{throw new Error("Runtime fixture network disabled");};
try{
  const arm=process.argv[2];const imported=performance.now();
  const donor=await import(pathToFileURL(dep("dist/core/compaction/compaction.js")).href),ai=await import("@earendil-works/pi-ai");
  const donorImportMs=performance.now()-imported;
  const armStart=performance.now();
  const call=arm==="direct"?(await import("./direct.ts")).directSummary:undefined;
  const service=arm==="contract"?(await import("./contract-adapter.ts")).piSummaryService:undefined;
  const armImportMs=performance.now()-armStart;
  const messages=[{role:"user",content:[{type:"text",text:"Deterministic runtime fixture"}],timestamp:1}];
  const captures:any[]=[],stream=summaryStream(ai,"runtime","normal",captures);
  const start=performance.now();
  const result=call?await call(donor,messages,donorModel,stream):await service!(donor,donorModel,stream).summarize({messages:messages as any});
  const invocationMs=performance.now()-start;
  console.log(JSON.stringify({arm,donorImportMs,armImportMs,invocationMs,processUptimeMs:process.uptime()*1000,
    text:result.text,usage:result.usage,calls:captures.length}));
}finally{await removeOwned(directory);}
