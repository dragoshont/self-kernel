/** Reproducible, owned staging only. Never writes installed dependencies. */
import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { baselineDigest, dep, hash, jsonHash, record, root, sources } from "../common.ts";
const here=dirname(fileURLToPath(import.meta.url));
const originals={compaction:await readFile(dep("dist/core/compaction/compaction.js"),"utf8"),
  utils:await readFile(dep("dist/core/compaction/utils.js"),"utf8")};
assert.equal(hash(originals.compaction),"8a2fe48e5d783b1e3f679cf625d1b691db3a17f7c3df3bbd537888b07df08feb");
assert.equal(hash(originals.utils),"68409c9ac824176e86be7a3a922dbc77dae77da8b612039c235eac7de6c6931d");
const changes:any[]=[],files:Record<string,string>={};
for(const version of ["v1","v2"]){
  const directory=join(here,"staged",version);await mkdir(directory,{recursive:true});
  for(const name of ["compaction","utils"] as const){
    let text=originals[name].replace(/from "(\.\.?\/[^"]+)"/gu,(match,specifier)=>{
      if(name==="compaction"&&specifier==="./utils.js")return match;
      const target=resolve(dirname(dep(`dist/core/compaction/${name}.js`)),specifier);
      let replacement=relative(directory,target).replaceAll("\\","/");
      if(!replacement.startsWith("."))replacement="./"+replacement;
      changes.push({version,file:`${name}.js`,kind:"import-placement-only",from:specifier,to:replacement});
      return `from "${replacement}"`;
    });
    if(version==="v2"&&name==="utils"){
      assert.equal(text.split("const TOOL_RESULT_MAX_CHARS = 2000;").length,2);
      text=text.replace("const TOOL_RESULT_MAX_CHARS = 2000;","const TOOL_RESULT_MAX_CHARS = 1024;");
      changes.push({version,file:"utils.js",kind:"synthetic-behavior-change",from:"2000",to:"1024"});
    }
    const path=join(directory,`${name}.js`);await writeFile(path,text,{flag:"wx"});files[relative(root,path)]=hash(text);
  }
}
const license=await readFile(join(root,"packages/conformance/test/fixtures/pi-permission-gate.LICENSE"));
await writeFile(join(here,"staged/LICENSE"),license,{flag:"wx"});files[relative(root,join(here,"staged/LICENSE"))]=hash(license);
await record("reuse-staging-01.json",{classification:"synthetic-update-source-staging",createdAt:new Date().toISOString(),baselineDigest,
  originalRetainedUnchanged:true,claim:"Staged v1 has placement-only rewrites. Staged v2 additionally changes one cap literal. Neither staged copy is unchanged upstream.",
  upstream:await sources(["node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/compaction.js","node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/utils.js"]),
  files,stagedDigest:jsonHash(Object.fromEntries(Object.entries(files).sort())),changes,
  command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/stage-update.ts"});
