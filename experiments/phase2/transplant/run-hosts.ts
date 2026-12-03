import { pathToFileURL } from "node:url";
import { readFile } from "node:fs/promises";
import { baselineDigest, dep, fresh, hash, isolate, jsonHash, record, removeOwned, sources, treeSources } from "../common.ts";
import type { Arm } from "./invoke.ts";
const [host="pi",arm="direct",version="original",run="01",...subset]=process.argv.slice(2);
const startedAt=new Date().toISOString(),start=performance.now();
const directory=await fresh(`transplant-${host}-${arm}`);await isolate(directory);
const globalFetch=globalThis.fetch;let deniedGlobalFetches=0;
globalThis.fetch=async()=>{deniedGlobalFetches++;throw new Error("Global network disabled for scripted fixture");};
const source=await treeSources(new URL(".",import.meta.url).pathname);
let result: any;
try{
  const donor=await import(version==="original"?pathToFileURL(dep("dist/core/compaction/compaction.js")).href
    :new URL(`./staged/${version}/compaction.js`,import.meta.url).href);
  const ai=await import("@earendil-works/pi-ai");
  result=host==="pi"?await (await import("./pi-host.ts")).runPi(directory,arm as Arm,donor,ai,subset.length?subset:undefined)
    :await (await import("./opencode-host.ts")).runOpenCode(directory,arm as Arm,donor,ai,subset.length?subset:undefined);
}catch(error){result={status:"BLOCKED",error:error instanceof Error?error.message:String(error),stack:error instanceof Error?error.stack?.split("\n").slice(0,8):undefined};}
finally{
  const endedAt=new Date().toISOString();globalThis.fetch=globalFetch;
  await record(`transplant-${host}-${arm}-${version}-${run}.json`,{classification:"scored-host-invocation",startedAt,endedAt,elapsedMs:performance.now()-start,
    baselineDigest,phase2SourceDigest:jsonHash(Object.fromEntries(Object.entries(source).sort())),source,
    manifestSha256:hash(await readFile(new URL("./manifest.json",import.meta.url))),
    upstream:await sources(["node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/compaction.js","node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/utils.js"]),
    command:`TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/run-hosts.ts ${process.argv.slice(2).join(" ")}`,
    environment:{node:process.version,platform:process.platform,arch:process.arch,homeIsolated:true,credentialSource:"public fixture string only",globalNetworkTrap:"observation not OS sandbox",deniedGlobalFetches},
    realInferenceCalls:0,paidAPICalls:0,harnessModelUsage:"unknown",version,result});
  await removeOwned(directory);
}
