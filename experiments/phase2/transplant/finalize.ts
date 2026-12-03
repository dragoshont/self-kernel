/** Append-only machine-readable handoff; no baseline/index/docs writes. */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFile,readdir,stat } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { baselineDigest,evidenceRoot,hash,jsonHash,record,root,sources,treeSources } from "../common.ts";
import { replay,selected } from "./replay.ts";
const directory=fileURLToPath(new URL(".",import.meta.url));
const source={...await treeSources(directory),...await sources(["experiments/phase2/common.ts"])};
const sortedSource=Object.fromEntries(Object.entries(source).sort()),phase2SourceDigest=jsonHash(sortedSource);
const ownFiles=Object.keys(source).filter(p=>p.startsWith("experiments/phase2/transplant/"));
const metrics:Record<string,any>={};
for(const path of ownFiles){const bytes=await readFile(join(root,path)),text=bytes.toString(),info=await stat(join(root,path));
  metrics[path.split("transplant/")[1]!]={bytes:bytes.length,lines:text.split("\n").length-(text.endsWith("\n")?1:0),
    nonblankLines:text.split("\n").filter(l=>l.trim()).length,createdAt:info.birthtime.toISOString(),modifiedAt:info.mtime.toISOString(),sha256:hash(bytes)};}
const sum=(names:string[])=>({files:names.length,bytes:names.reduce((n,p)=>n+metrics[p].bytes,0),lines:names.reduce((n,p)=>n+metrics[p].lines,0),paths:names});
const load=async(name:string)=>JSON.parse(await readFile(join(evidenceRoot,name),"utf8"));
const replayResult=await replay(),probe=await load("transplant-import-resolution-01.json"),runtime=await load("reuse-runtime-01.json"),maintenance=await load("reuse-maintenance-01.json");
const tscArgs=["node_modules/typescript/bin/tsc","--noEmit","--target","es2022","--module","nodenext","--allowImportingTsExtensions","--skipLibCheck","--strict",
  ...["direct.ts","contract.ts","contract-adapter.ts","contract.typecheck.ts"].map(f=>`experiments/phase2/transplant/${f}`)];
let typecheck:any;try{const output=await promisify(execFile)(process.execPath,tscArgs,{cwd:root,timeout:60000,maxBuffer:1024*1024});typecheck={status:"PASS",stdout:output.stdout,stderr:output.stderr};}
catch(error:any){typecheck={status:"FAIL",error:error.message,stdout:error.stdout,stderr:error.stderr};}
typecheck.command="node "+tscArgs.join(" ");
const direct=sum(["direct.ts"]),contract=sum(["contract.ts","contract-adapter.ts"]),contractConformance=sum(["contract.typecheck.ts"]);
const costs={classification:"scoped-native-hook-vs-optional-contract-cost-comparison",createdAt:new Date().toISOString(),baselineDigest,phase2SourceDigest,source:sortedSource,
  outcome:"No incremental maintenance reduction observed; contract has additional setup surface. H2 benefit criterion unmet for this event, not a general lifetime result.",
  arms:{directNative:{perComponent:direct},commonContract:{designAndTypes:sum(["contract.ts"]),perComponentAdapter:sum(["contract-adapter.ts"]),runtimeTotal:contract,extraConformance:contractConformance}},
  extraContractRuntimeOverDirect:{files:contract.files-direct.files,bytes:contract.bytes-direct.bytes,lines:contract.lines-direct.lines},
  extraContractIncludingCompileConformance:{files:contract.files+contractConformance.files-direct.files,bytes:contract.bytes+contractConformance.bytes-direct.bytes,lines:contract.lines+contractConformance.lines-direct.lines},
  sharedChargedToBoth:{hostProjection:sum(["projection.ts"]),comparisonDispatchHarness:sum(["invoke.ts"]),
    combinedHostSetupHooksAndFixtures:sum(["pi-host.ts","opencode-host.ts"]),
    warning:"Host files combine production-style seam mapping and research instrumentation; their full size is NOT claimed to be pure adapter cost. Same files serve both arms."},
  stagedDonorSource:sum(["staged/v1/compaction.js","staged/v1/utils.js","staged/v2/compaction.js","staged/v2/utils.js","staged/LICENSE"]),
  allOwnedExperimentalFiles:sum(Object.keys(metrics)),fileMetrics:metrics,
  setupSteps:{both:["Obtain and pin licensed existing donor and target packages","Isolate auth/config and provide explicit scripted summary stream","Map supported target message/tool-result parts","Register supported native compaction hook","Return summary/usage to host; inspect committed state and next actual provider request"],
    directOnly:["Call donor generateSummaryWithUsage directly with native arguments"],contractOnly:["Define SummaryRequest/SummaryService/SummaryResult","Create donor adapter and call service.summarize","Maintain compile-only neutral-contract conformance"]},
  dependencyBurden:{identicalExternalDonorClosure:true,newExternalPackagesForContract:0,versionSpecificInternalPath:true,observedLoadedFiles:probe.loadedFileCount,
    donorCodingAgentFiles:probe.codingAgentFileCount,packages:probe.packages,bytes:probe.files.reduce((n:number,f:any)=>n+f.bytes,0),closureDigest:probe.closureDigest,
    codingAgentRootLoaded:probe.rootCodingAgentEntryLoaded,agentSessionLoadedInTargetProbe:probe.agentSessionLoaded,interactiveLoaded:probe.interactiveLoaded},
  equivalentFunctionality:replayResult.outcomes.filter(c=>c.scope),typecheck,
  maintenance:{source:"reuse-maintenance-01.json",frozenSyntheticEvent:"tool-result serialization cap 2000->1024",sameDonorChangeAllConsumers:true,
    directConsumerEdits:0,contractConsumerEdits:0,donorBehaviorLinesChanged:1,outcomes:maintenance.outcomes.map((c:any)=>({host:c.host,arm:c.arm,status:c.status})),
    limitation:"This is a fixed donor-constant change; no adapter break was induced, and there is no measured propagation advantage for either arm."},
  runtime:{source:"reuse-runtime-01.json",rawWarm:runtime.outcomes[0].warm,rawCold:runtime.outcomes[0].cold,
    scope:runtime.scope,descriptiveOnly:true,wholeHostLatencyMeasured:false},
  intervals:{method:"Filesystem create/modified timestamps and host-run startedAt/endedAt are visible intervals, not human work time or token accounting.",
    nativeWiring:{createdAt:metrics["direct.ts"].createdAt,modifiedAt:metrics["direct.ts"].modifiedAt},
    contractDesign:{createdAt:metrics["contract.ts"].createdAt,modifiedAt:metrics["contract.ts"].modifiedAt},
    contractAdapter:{createdAt:metrics["contract-adapter.ts"].createdAt,modifiedAt:metrics["contract-adapter.ts"].modifiedAt},
    knowledgeAsymmetry:"Same coordinator knows both arms; no causal independent build-time comparison is supported."},
  interventions:{sharedFixtureDefectsCorrected:3,sharedFixtureCorrectionBatches:2,stagingSyntaxCorrected:1,directSpecificSemanticPatches:0,contractSpecificSemanticPatches:0,
    note:"Shared corrections: native Pi retention budget, stream error-event field, then explicit Pi tool allowlist (the first two were corrected together). All numbered failures retained."},
  inferenceCalls:0,paidAPICalls:0,coordinatorModelUsage:"unknown",coordinatorCost:"unknown",activeHumanTime:"unknown",newSubscriptions:0,newInstalls:0};
await record("reuse-cost-01.json",costs);
const families=[
  {id:"F01",name:"empty/short history",status:"FAIL",nativePi:"PASS",target:"Empty no-op; small nonempty manually compacts, contrary to frozen Pi-parity expectation. Both target-arm assertions retained as failures."},
  {id:"F02",name:"ordinary multi-turn",status:"PASS",nativePi:"PASS",target:"Unchanged donor prompt, committed marker/usage, next actual provider context verified in both arms."},
  {id:"F03",name:"exact threshold",status:"PARTIAL",nativePi:"Pure shouldCompact below/equal/above control passes",target:"NOT_RUN: target threshold/cut policy belongs to target host and is not Pi's policy; no parity claim."},
  {id:"F04",name:"interleaved tool/result",status:"PASS",nativePi:"PASS",target:"Actual harmless in-memory tool loop; donor serializes tool call/name/arguments and result."},
  {id:"F05",name:"long tool output",status:"PASS",nativePi:"PASS",target:"Exact original 2000 prefix/truncation and synthetic 1024 prefix verified, both arms/hosts and v1 isolation."},
  {id:"F06",name:"split-turn",status:"PARTIAL",nativePi:"PASS: actual default host merged two summary requests and usage",target:"NOT_TRANSFERRED: target seam has no Pi preparation/tree; summary hook does not recreate split-turn compactor."},
  {id:"F07",name:"prior summary",status:"PARTIAL",nativePi:"PASS: prior-summary tags/update prompt",target:"Prior committed summary reaches later donor request as ordinary transcript text; no Pi update-tag protocol parity."},
  {id:"F08",name:"repeated compaction",status:"PASS",nativePi:"PASS",target:"After additional old/recent history, second actual donor summary commits and reaches next request. Immediate recompact/no-op parity is not claimed."},
  {id:"F09",name:"read/modified tracking",status:"PARTIAL",nativePi:"PASS: actual default control tracks read-only/modified files",target:"NOT_TRANSFERRED by summary-generation-only adapter."},
  {id:"F10",name:"unknown/custom message",status:"PARTIAL",nativePi:"Known custom native default control passes; unknown role omitted in standalone supplement",target:"NOT_AVAILABLE: no arbitrary equivalent host custom-role injection claimed; common contract excludes these roles."},
  {id:"F11",name:"provider error",status:"PASS",nativePi:"PASS",target:"Donor error yields failed compaction with no completed summary; no native-model fallback."},
  {id:"F12",name:"truncated summary",status:"PASS",nativePi:"PASS",target:"Length-stop donor response rejected; no completed summary."},
  {id:"F13",name:"malformed summary",status:"PARTIAL",nativePi:"Tool-call response rejected; empty text accepted/committed",target:"Tool-call response rejected; empty text also commits. No shape/quality validator is claimed."},
  {id:"F14",name:"cancel-before",status:"PARTIAL",nativePi:"Actual cancel hook prevents provider/commit; injected pre-aborted donor signal alone is accepted",target:"Injected pre-aborted donor signal commits in both arms (FAIL); actual pre-hook/queued cancellation NOT_RUN."},
  {id:"F15",name:"cancel-during",status:"PARTIAL",nativePi:"Actual abortCompaction signal prevents commit",target:"Actual sessions.interrupt prevents commit in both arms (PASS), but hook has no AbortSignal and does not cancel donor automatically; injected donor-signal-only cases commit (FAIL)."},
  {id:"F16",name:"required-service-unavailable",status:"PASS",nativePi:"PASS",target:"Missing required scripted summary service rejects; no fallback or live inference."},
];
const allNames=(await readdir(evidenceRoot)).filter(n=>/^(transplant-|reuse-).*\.json$/u.test(n)).sort();
const retained:any[]=[];
for(const name of allNames){const bytes=await readFile(join(evidenceRoot,name)),r=JSON.parse(bytes.toString());retained.push({name,sha256:hash(bytes),bytes:bytes.length,
  classification:r.classification,caseCount:r.result?.outcomes?.length,caseStatuses:r.result?.outcomes?.reduce((a:any,c:any)=>(a[c.status]=(a[c.status]??0)+1,a),{}),
  status:r.status??r.result?.status});}
const canonical:any[]=[];
for(const host of ["pi","opencode"] as const)for(const arm of ["direct","contract"] as const){
  const normal=await load(selected[host][arm]),short=await load(selected[host][arm==="direct"?"shortDirect":"shortContract"]);
  canonical.push(...[...normal.result.outcomes,...short.result.outcomes].map(c=>({host,arm,id:c.id,status:c.status})));}
const upstream=await sources(["node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/compaction.js","node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/utils.js"]);
await record("transplant-results-01.json",{classification:"phase2-scoped-transplant-final-handoff",createdAt:new Date().toISOString(),baselineDigest,phase2SourceDigest,source:sortedSource,upstream,
  H1:{status:"PARTIAL",scopedSummaryReuse:"PASS",fullPiCompactorReplacement:"NOT_ESTABLISHED",installedCLI:"NOT_CLAIMED; parent owns separate stopped installed-CLI arm"},
  H2:{status:"FAIL",meaning:"No measured incremental reduction at equivalent observed summary-hook functionality; no lifetime/general-causality claim"},
  frozenManifestRecord:"transplant-manifest-01.json",manifestSha256:hash(await readFile(join(directory,"manifest.json"))),
  families,familyStatusCounts:families.reduce((a:any,c)=>(a[c.status]=(a[c.status]??0)+1,a),{}),
  canonicalOriginalRecords:selected,canonicalOriginalHostCaseCount:canonical.length,canonicalOriginalCases:canonical,
  canonicalOriginalCaseStatusCounts:canonical.reduce((a:any,c)=>(a[c.status]=(a[c.status]??0)+1,a),{}),
  nativeDefaultControl:"transplant-pi-default-original-02.json",nativeSupplement:"transplant-supplement-01.json",nativeTargetInterrupt:"transplant-native-interrupt-01.json",
  independentReplay:replayResult,maintenance:"reuse-maintenance-01.json",runtime:"reuse-runtime-01.json",cost:"reuse-cost-01.json",typecheck,
  importResolution:{record:"transplant-import-resolution-01.json",loadedFileCount:probe.loadedFileCount,codingAgentFileCount:probe.codingAgentFileCount,
    packageCount:probe.packageCount,closureDigest:probe.closureDigest,rootCodingAgentEntryLoaded:probe.rootCodingAgentEntryLoaded,agentSessionLoaded:probe.agentSessionLoaded,interactiveLoaded:probe.interactiveLoaded},
  priorFailuresRetained:[
    {record:"transplant-pi-direct-original-01.json",reason:"Fixture retention budget selected no removable history; includes unavailable false positive corrected before final comparison."},
    {record:"transplant-opencode-direct-original-01.json",reason:"Fixture wrong terminal error-event field caused process crash; lost in-memory observations not reconstructed."},
    {record:"transplant-pi-direct-original-02.json",reason:"Empty native tool allowlist produced tool-not-found receipt; retained and shared fixture corrected."},
    {record:"transplant-pi-contract-original-01.json",reason:"Same shared tool-allowlist defect, retained."},
    {record:"transplant-pi-default-original-01.json",reason:"Same shared tool-allowlist defect in default native control, retained."},
    {record:"reuse-staging-error-01.json",reason:"Regex syntax error before any staging writes, retained."}],
  retainedArtifactsBeforeThisFinalRecord:retained,
  limitations:["No semantic summary-quality evaluation: instrumented scripted streams, explicitly not live models","No installed-CLI or full Pi lifecycle/cut-point parity","Version-specific internal donor import; dynamic closure is neither dependency-free nor exhaustive over future paths",
    "Unknown roles, file tracking, split-turn and previous-summary protocol do not all transfer","Actual native interrupt and donor-signal injection are distinct observations","Upstream omits exact tool-call ID binding in serialized prompt","No OS sandbox, authority boundary, arbitrary tool/process/network/delegation mediation, or durable restart profile",
    "Same coordinator builds both arms; exposed model usage/cost and active human time unknown","Source digest covers owned experimental files and read-only common.ts; recorded baseline digest is supplied protocol binding, not a new whole-baseline rehash"],
  inferenceCalls:0,paidAPICalls:0,noSeparateSubscriptionOrBillingChange:true,noPackageInstall:true,noBaselineEdits:true,noGitIndexEdits:true,noOtherAgents:true,
  command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/finalize.ts"});
