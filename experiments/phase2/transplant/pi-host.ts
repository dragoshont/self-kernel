import { join } from "node:path";
import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { dep, jsonHash } from "../common.ts";
import { hostCases, type HostCase } from "./cases.ts";
import { invoke, type Arm } from "./invoke.ts";
import { assertion, cleanError, cost, donorModel, LONG_TOOL, observe, OLD, RECENT, safeCaptures, summaryMarker, summaryStream, usage } from "./support.ts";

export async function runPi(directory: string, arm: Arm, donor: any, ai: any, subset?: string[]) {
  // Real native host is intentionally loaded only for this native-control process.
  const pi = await import(pathToFileURL(dep("dist/index.js")).href);
  const outcomes: any[] = [];
  for (const scenario of hostCases.filter(c => !subset || subset.includes(c.id))) {
    const cwd = join(directory, scenario.id); await mkdir(cwd, {recursive:true});
    const hostCaptures: any[] = [], donorCaptures: any[] = [], hookCaptures: any[] = [], donorErrors: string[] = [];
    const controller = new AbortController();
    if (scenario.cancelBefore) controller.abort();
    let activeSummary = false, toolPending = !!scenario.tool, session: any, runtime: any, currentID = scenario.id;
    const abortStarted = () => { if (!scenario.cancelBefore) queueMicrotask(() => session.abortCompaction()); };
    const scriptedSummary = () => summaryStream(ai,currentID,scenario.mode,donorCaptures,abortStarted);
    let hostError: string | undefined, setupError: string | undefined;
    const compactResults: any[] = [];
    try {
      runtime = await pi.ModelRuntime.create({ authPath:join(cwd,"auth.json"), modelsPath:null,
        modelsStorePath:join(cwd,"models.sqlite"), refreshOnCreate:false });
      runtime.registerProvider("phase2-summary", { api:donorModel.api, baseUrl:donorModel.baseUrl, apiKey:"fixture",
        models:[{id:donorModel.id,name:donorModel.name,input:["text"],reasoning:false,contextWindow:200000,maxTokens:512,cost}],
        streamSimple(model: any, context: any, options: any) {
          const serialized = JSON.stringify(context);
          if (serialized.includes("You are a context summarization assistant")) {
            if (arm !== "default") throw new Error("Unexpected native fallback summary request");
            return scriptedSummary()!(model,context,options);
          }
          hostCaptures.push({ ...observe(context), raw:structuredClone(context) });
          const stream = ai.createAssistantMessageEventStream();
          const withTool = toolPending; toolPending = false;
          stream.push({type:"done",reason:withTool?"toolUse":"stop",message:{role:"assistant",
            content:withTool?[{type:"toolCall",id:"call_fixture",name:"phase2_marker",arguments:{path:"fixture.txt"}}]
              :[{type:"text",text:"Fixture answer"}], api:model.api,provider:model.provider,model:model.id,
            stopReason:withTool?"toolUse":"stop",timestamp:1,usage:{...usage,input:100,output:2,totalTokens:102}}});
          return stream;
        } });
      // Pi includes the overflowing message at its cut; 1000 keeps RECENT and frees OLD.
      // OpenCode's native default remains 15000. Cut-point equivalence is not claimed.
      const settings = pi.SettingsManager.inMemory({compaction:{enabled:false,reserveTokens:1024,keepRecentTokens:1000},
        retry:{enabled:false,maxRetries:0,baseDelayMs:0},cacheWarming:"off"});
      const manager = pi.SessionManager.inMemory(cwd);
      const loader = new pi.DefaultResourceLoader({cwd,agentDir:cwd,settingsManager:settings,noSkills:true,
        noContextFiles:true,noPromptTemplates:true,noThemes:true,
        extensionFactories:arm === "default" ? [] : [(api: any) => {
          api.on("session_before_compact",async (event: any) => {
            const prep=event.preparation;
            hookCaptures.push({messages:observe({messages:prep.messagesToSummarize}),
              prefix:observe({messages:prep.turnPrefixMessages}),isSplitTurn:prep.isSplitTurn,
              previousSummary:prep.previousSummary,firstKeptEntryId:prep.firstKeptEntryId});
            if (prep.isSplitTurn) { donorErrors.push("Summary-only scope rejects split-turn preparation"); return {cancel:true}; }
            try {
              const signal = scenario.cancelBefore ? controller.signal : event.signal;
              const result=await invoke(arm,donor,prep.messagesToSummarize,scriptedSummary(),
                {signal,previousSummary:prep.previousSummary,instructions:event.customInstructions});
              return {compaction:{summary:result.text,usage:result.usage,firstKeptEntryId:prep.firstKeptEntryId,
                tokensBefore:prep.tokensBefore,details:{scope:"summary-generation-only",arm}}};
            } catch(error) { donorErrors.push(cleanError(error)); return {cancel:true}; }
          });
        }]});
      await loader.reload();
      const result=await pi.createAgentSession({cwd,agentDir:cwd,modelRuntime:runtime,
        model:runtime.getModel("phase2-summary","scripted"),resourceLoader:loader,settingsManager:settings,
        sessionManager:manager,tools:["phase2_marker"],customTools:[{name:"phase2_marker",label:"In-memory fixture",description:"Harmless in-memory result",
          parameters:{type:"object",properties:{path:{type:"string"}},required:["path"],additionalProperties:false},
          async execute() { return {content:[{type:"text",text:scenario.tool === "long"?LONG_TOOL:"TOOL_HEAD|short result"}],details:{fixture:true}}; }}]});
      session=result.session;
      if (result.extensionsResult.errors.length) throw new Error("Native extension load error: "+JSON.stringify(result.extensionsResult.errors));
      if (!scenario.short) { await session.prompt(OLD); await session.prompt(RECENT); }
      else if (scenario.seedText) await session.prompt(scenario.seedText);
      try { activeSummary=true; compactResults.push(await session.compact()); }
      catch(error) { hostError=cleanError(error); }
      finally { activeSummary=false; }
      const firstStored=manager.getEntries().filter((e: any)=>e.type==="compaction");
      if (scenario.repeat && firstStored.length) {
        currentID="prior_second";
        await session.prompt("SECOND_OLD_MARKER "+OLD); await session.prompt(RECENT);
        try { activeSummary=true; compactResults.push(await session.compact()); }
        catch(error) { hostError=cleanError(error); }
        finally { activeSummary=false; }
      }
      const stored=manager.getEntries().filter((e: any)=>e.type==="compaction");
      const afterContext=structuredClone(session.messages);
      const nextIndex=hostCaptures.length;
      await session.prompt("AFTER_COMPACTION");
      const next=hostCaptures.slice(nextIndex);
      const shouldCommit=["normal","empty"].includes(scenario.mode)&&!scenario.short;
      const shouldReject=["error","length","toolCall","unavailable"].includes(scenario.mode);
      const expectedMarker=summaryMarker(scenario.repeat?"prior_second":scenario.id);
      const checks=[
        assertion("native_compaction_hook_or_default_invoked",scenario.short?donorCaptures.length===0:
          donorCaptures.length>0||(scenario.mode==="unavailable"&&hookCaptures.length>0)),
        ...(shouldCommit?[assertion("stored_compaction",stored.length>0),
          assertion("next_provider_sees_committed_summary",scenario.mode==="empty"?stored.length>0:next.some((c: any)=>JSON.stringify(c.raw).includes(expectedMarker))),
          assertion("donor_usage_stored",stored.some((c: any)=>c.usage?.totalTokens===53))]:[]),
        ...(shouldReject?[assertion("rejected_without_compaction_commit",stored.length===0)]:[]),
        ...(scenario.short?[assertion("too_small_has_no_commit",stored.length===0)]:[]),
        ...(scenario.tool?[assertion("serialized_tool_call",donorCaptures.some(c=>c.toolCall)),
          assertion("serialized_tool_result",donorCaptures.some(c=>c.toolResult)),
          assertion("serialized_result_head",donorCaptures.some(c=>c.toolHead))]:[]),
        ...(scenario.tool==="long"?[assertion("long_result_truncated",donorCaptures.some(c=>c.truncation&&!c.toolTail))]:[]),
        ...(scenario.repeat?[assertion("previous_summary_update_prompt",donorCaptures.some(c=>c.priorTags&&c.donorSummary)),
          assertion("two_compactions_committed",stored.length===2)]:[]),
        ...(scenario.mode==="abort"?[assertion("aborted_summary_not_committed",stored.length===0)]:[]),
      ];
      outcomes.push({id:scenario.id,family:scenario.family,status:checks.every(c=>c.pass)?"PASS":"FAIL",checks,
        hostError,donorErrors,hookCaptures,donorCaptures,hostCaptures:hostCaptures.map(({raw,...rest})=>rest),
        nextProviderRequests:next,storedCompactions:stored,contextObservation:observe({messages:afterContext}),
        compactResults,emptyTextAccepted:scenario.mode==="empty"?stored.length>0:undefined,
        cancellationNote:scenario.cancelBefore?"Injected pre-aborted donor signal, not Pi host pre-cancel API":undefined});
    } catch(error) {
      setupError=cleanError(error); outcomes.push({id:scenario.id,family:scenario.family,status:"BLOCKED",setupError,
        hostError,donorErrors,hookCaptures,donorCaptures:safeCaptures(donorCaptures),hostCaptures:safeCaptures(hostCaptures)});
    } finally { session?.dispose(); await runtime?.close?.(); }
  }
  return {host:"Pi SDK 1.7.0",arm,outcomes};
}
