/** Dynamic load observation for ONLY the target donor import, not native Pi host setup. */
import { registerHooks } from "node:module";
import { readFileSync, existsSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { baselineDigest, dep, fresh, hash, isolate, jsonHash, record, removeOwned, root } from "../common.ts";
const directory=await fresh("transplant-import-probe");await isolate(directory);
globalThis.fetch=async()=>{throw new Error("Probe network disabled");};
const loaded=new Map<string,any>(),resolved=new Set<string>();
function label(path: string){return path.includes("/node_modules/")?"node_modules/"+path.split("/node_modules/").at(-1):relative(root,path);}
const hooks=registerHooks({resolve(specifier,context,next){const value=next(specifier,context);resolved.add(value.url);return value;},
  load(url,context,next){const value=next(url,context);if(url.startsWith("file:")){
    const path=fileURLToPath(url);let bytes:Buffer|undefined;try{bytes=readFileSync(path);}catch{}
    let packageInfo:any;let at=dirname(path);
    for(let i=0;i<20;i++){const p=join(at,"package.json");if(existsSync(p)){try{const info=JSON.parse(readFileSync(p,"utf8"));packageInfo={name:info.name,version:info.version,license:info.license};break;}catch{}}
      const parent=dirname(at);if(parent===at)break;at=parent;}
    loaded.set(label(path),{file:label(path),format:value.format,bytes:bytes?.length,sha256:bytes?hash(bytes):undefined,package:packageInfo});
  }return value;}});
const start=performance.now();let error:string|undefined,exports:string[]=[];
try{const donor=await import(pathToFileURL(dep("dist/core/compaction/compaction.js")).href);exports=Object.keys(donor);}
catch(e){error=e instanceof Error?e.message:String(e);}
const elapsedMs=performance.now()-start;hooks.deregister();
const files=[...loaded.values()].sort((a,b)=>a.file.localeCompare(b.file));
const codingFiles=files.filter(f=>f.file.includes("@earendil-works/pi-coding-agent/"));
const packages=[...new Map(files.filter(f=>f.package?.name).map(f=>[f.package.name+"@"+f.package.version,f.package])).values()].sort((a:any,b:any)=>a.name.localeCompare(b.name));
await record("transplant-import-resolution-01.json",{classification:"observed-donor-component-import-closure",baselineDigest,
  sourceSha256:hash(readFileSync(fileURLToPath(import.meta.url))),command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/probe.ts",
  caveat:"Records loads after hook installation; node builtins and preloaded tsx/runtime helpers are excluded. This is a version-specific dynamic import observation, not an exhaustive future-path dependency theorem.",
  elapsedMs,error,exports,loadedFileCount:files.length,codingAgentFileCount:codingFiles.length,packageCount:packages.length,
  rootCodingAgentEntryLoaded:codingFiles.some(f=>f.file.endsWith("/dist/index.js")),
  agentSessionLoaded:codingFiles.some(f=>f.file.endsWith("/agent-session.js")),
  interactiveLoaded:codingFiles.some(f=>f.file.includes("/modes/interactive/")),
  sessionManagerLoaded:codingFiles.some(f=>f.file.endsWith("/session-manager.js")),
  piAiLoaded:files.some(f=>f.file.includes("@earendil-works/pi-ai/")),
  files,packages,closureDigest:jsonHash(Object.fromEntries(files.map(f=>[f.file,f.sha256]))),realInferenceCalls:0});
await removeOwned(directory);
