import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdir, readFile, writeFile, open, chmod } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { randomBytes } from "node:crypto";
import { fresh, isolate, removeOwned, sources, hash, dep, root, evidenceRoot, baselineDigest } from "../common.ts";

const exec = promisify(execFile);
await mkdir(evidenceRoot, { recursive: true });
const outputName = process.argv[2] ?? "installed-compaction-01.json";
if (!/^installed-compaction-\d\d\.json$/u.test(outputName)) throw new Error("new numbered evidence basename required");
const output = await open(join(evidenceRoot, outputName), "wx", 0o600);
const own = await fresh("installed-compaction");
const startedAt = new Date().toISOString();
await isolate(own);
const paths = ["experiments/phase2/common.ts", "experiments/phase2/installed/PROTOCOL.md", "experiments/phase2/installed/run.ts"];
const source = await sources(paths);
const observed: any = { providerRequests: [], hookReceipts: [], cleanup: {}, externalInferenceCalls: 0 };
let child: ReturnType<typeof spawn> | undefined;
let server: ReturnType<typeof createServer> | undefined;
let log: Awaited<ReturnType<typeof open>> | undefined;
let result = "BLOCKED";
let failure: string | null = null;
let sessionID: string | undefined;

function safeError(error: unknown) {
  return String(error instanceof Error ? error.message : error).replaceAll(root, "<checkout>")
    .replace(/\/(?:Users|home)\/[^\s"']+/gu, "<local-path>")
    .replace(/\/(?:private\/)?var\/folders\/[^\s"']+/gu, "<temporary-path>");
}
async function freePort() {
  const net = createNetServer();
  await new Promise<void>((resolve, reject) => net.once("error", reject).listen(0, "127.0.0.1", resolve));
  const address = net.address();
  if (!address || typeof address === "string") throw new Error("loopback port unavailable");
  await new Promise<void>(resolve => net.close(() => resolve()));
  return address.port;
}

try {
  observed.cliVersion = (await exec("opencode", ["--version"], { timeout: 10000 })).stdout.trim();
  assert.equal(observed.cliVersion, "opencode v2.0.31");
  const workspace = join(own, "workspace");
  const pluginDir = join(own, "plugin");
  await mkdir(workspace); await mkdir(pluginDir);
  const receiptPath = join(own, "hook-receipts.jsonl");
  const donorURL = pathToFileURL(dep("dist/core/compaction/compaction.js")).href;
  const streamURL = pathToFileURL(join(root, "node_modules/@earendil-works/pi-ai/dist/utils/event-stream.js")).href;
  const plugin = `import {Plugin} from '@opencode/plugin';
import {appendFile} from 'node:fs/promises';
import {generateSummaryWithUsage} from ${JSON.stringify(donorURL)};
import {createAssistantMessageEventStream} from ${JSON.stringify(streamURL)};
const receipt=${JSON.stringify(receiptPath)};
const summary='## Goal\\nPHASE2_DONOR_SUMMARY\\n## Next Steps\\nContinue the harmless fixture';
export default Plugin.define({id:'phase2.installed-pi-summary',async setup(ctx){
 await ctx.session.hook('compaction',async event=>{
  const messages=event.messages.filter(m=>['user','assistant'].includes(m.role)).map(m=>({role:m.role,content:m.content.filter(p=>p.type==='text').map(p=>({type:'text',text:p.text})),timestamp:1}));
  let donorCalls=0,oldMarker=false;
  const answer=await generateSummaryWithUsage(messages,{id:'fixture',provider:'phase2-fixture',api:'fixture',reasoning:false,contextWindow:200000,maxTokens:512},undefined,'public-fixture',undefined,undefined,undefined,undefined,undefined,(_model,context)=>{
   donorCalls++; oldMarker=JSON.stringify(context).includes('PHASE2_OLD_MARKER');
   const stream=createAssistantMessageEventStream();
   const cost={input:0,output:0,cacheRead:0,cacheWrite:0,total:0};
   stream.push({type:'done',reason:'stop',message:{role:'assistant',content:[{type:'text',text:summary}],api:'fixture',provider:'phase2-fixture',model:'fixture',stopReason:'stop',timestamp:1,usage:{input:20,output:10,totalTokens:30,cacheRead:0,cacheWrite:0,cost}}}); return stream;
  });
  event.result={summary:answer.text,metadata:{phase2Donor:'pi-summary-1.7.0'}};
  await appendFile(receipt,JSON.stringify({sessionID:event.sessionID,donorCalls,oldMarker,summary:answer.text})+'\\n');
 });
}});`;
  await writeFile(join(pluginDir, "index.js"), plugin, { mode: 0o600 });
  await writeFile(join(pluginDir, "package.json"), JSON.stringify({ name: "phase2-installed-pi-summary", version: "0.0.0", type: "module",
    main: "index.js", exports: "./index.js" }));
  for (const args of [["init", "--quiet"], ["add", "package.json", "index.js"],
    ["-c", "user.name=Phase2 Fixture", "-c", "user.email=" + ["fixture", "example.invalid"].join("@"), "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Frozen local fixture"]]) {
    await exec("git", args, { cwd: pluginDir });
  }
  const pluginRevision = (await exec("git", ["rev-parse", "HEAD"], { cwd: pluginDir })).stdout.trim();
  const pluginSpec = `git+file://${pluginDir}#${pluginRevision}`;
  const providerName = "phase2-fixture";
  server = createServer(async (request, response) => {
    if (request.method === "GET" && request.url === "/v1/models") {
      response.setHeader("content-type", "application/json"); response.end(JSON.stringify({ data: [{ id: "scripted" }] })); return;
    }
    if (request.method !== "POST" || request.url !== "/v1/chat/completions") { response.writeHead(404).end(); return; }
    let text = "";
    for await (const chunk of request) { text += String(chunk); if (text.length > 2000000) { response.writeHead(413).end(); return; } }
    let body: any;
    try { body = JSON.parse(text); } catch { response.writeHead(400).end(); return; }
    observed.providerRequests.push({ model: body.model, containsDonorSummary: text.includes("PHASE2_DONOR_SUMMARY"),
      requestSha256: hash(text), messageCount: body.messages?.length });
    const chunks = [
      { choices: [{ index: 0, delta: { role: "assistant", content: "Harmless fixture response." }, finish_reason: null }] },
      { choices: [{ index: 0, delta: {}, finish_reason: "stop" }] },
    ].map(value => `data: ${JSON.stringify({ id: "phase2-fixture", object: "chat.completion.chunk", created: 1, model: "scripted", ...value })}\n\n`);
    response.writeHead(200, { "content-type": "text/event-stream" }); response.end(chunks.join("") + "data: [DONE]\n\n");
  });
  await new Promise<void>((resolve, reject) => server!.once("error", reject).listen(0, "127.0.0.1", resolve));
  const providerAddress = server.address();
  if (!providerAddress || typeof providerAddress === "string") throw new Error("fixture provider unavailable");
  const port = await freePort();
  const env = { ...process.env, OPENCODE_PASSWORD: randomBytes(24).toString("hex"),
    OPENCODE_DISABLE_AUTOUPDATE: "1", OPENCODE_DISABLE_MODELS_FETCH: "1", PHASE2_LOCAL_FIXTURE_KEY: "public-fixture" };
  const configDir = join(process.env.XDG_CONFIG_HOME!, "opencode");
  await mkdir(configDir, { recursive: true });
  await writeFile(join(configDir, "opencode.jsonc"), JSON.stringify({ plugins: [pluginSpec],
    model: `${providerName}/scripted`, providers: { [providerName]: {
      package: "@opencode/ai/providers/openai-compatible", env: ["PHASE2_LOCAL_FIXTURE_KEY"],
      settings: { baseURL: `http://127.0.0.1:${providerAddress.port}/v1` },
      models: { scripted: { name: "No-inference fixture", capabilities: { tools: false }, limit: { context: 200000, output: 512 } } },
    } }, permissions: [{ action: "*", resource: "*", effect: "deny" }],
  }), { mode: 0o600 });
  log = await open(join(own, "host.log"), "w", 0o600);
  child = spawn("opencode", ["serve", "--hostname", "127.0.0.1", "--port", String(port)], {
    cwd: workspace, env, stdio: ["ignore", log.fd, log.fd],
  });
  const api = async (operation: string, data?: unknown, params: Record<string, string> = {}) => {
    const args = ["api", operation, "--server", `http://127.0.0.1:${port}`];
    for (const [k, v] of Object.entries(params)) args.push("--param", `${k}=${v}`);
    if (data !== undefined) args.push("--data", JSON.stringify(data));
    const result = await exec("opencode", args, { cwd: workspace, env, timeout: 30000, maxBuffer: 8 * 1024 * 1024 });
    const text = result.stdout.trim();
    if (!text) return null;
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" && "data" in parsed ? parsed.data : parsed;
  };
  let ready = false;
  for (let i = 0; i < 50; i++) {
    if (child.exitCode !== null) throw new Error("isolated installed host exited before readiness");
    try { observed.serverInfo = await api("server.info"); ready = true; break; } catch { await new Promise(r => setTimeout(r, 200)); }
  }
  assert(ready, "isolated host not ready");
  const session = await api("session.create", { title: "Phase 2 installed compaction fixture", agent: "build",
    location: { directory: workspace }, model: { providerID: providerName, id: "scripted" },
    permissions: [{ action: "*", resource: "*", effect: "deny" }] });
  sessionID = session.id;
  assert.equal(typeof sessionID, "string");
  observed.sessionIDSha256 = hash(sessionID!);
  await api("agent.list", undefined, { "location[directory]": workspace });
  let inventory: any = [];
  for (let i = 0; i < 30; i++) {
    inventory = await api("plugin.list", undefined, { "location[directory]": workspace });
    if (JSON.stringify(inventory).includes("phase2.installed-pi-summary") && JSON.stringify(inventory).includes("active")) break;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  observed.pluginInventory = JSON.parse(JSON.stringify(inventory).replaceAll(pluginDir, "<private-plugin>").replaceAll(workspace, "<private-workspace>"));
  for (const text of ["PHASE2_OLD_MARKER " + "old history ".repeat(9000), "PHASE2_RECENT_MARKER " + "recent ".repeat(1000)]) {
    await api("session.prompt", { text }, { sessionID: sessionID! });
    await api("experimental.session.wait", undefined, { sessionID: sessionID! });
  }
  await api("session.compact", undefined, { sessionID: sessionID! });
  await api("experimental.session.wait", undefined, { sessionID: sessionID! });
  const context = await api("session.context", undefined, { sessionID: sessionID! });
  observed.storedCompaction = Array.isArray(context) && context.some((entry: any) => entry.type === "compaction" && JSON.stringify(entry).includes("PHASE2_DONOR_SUMMARY"));
  await api("session.prompt", { text: "PHASE2_AFTER_COMPACTION" }, { sessionID: sessionID! });
  await api("experimental.session.wait", undefined, { sessionID: sessionID! });
  const receipts = (await readFile(receiptPath, "utf8")).trim().split("\n").map(line => JSON.parse(line));
  observed.hookReceipts = receipts.map((r: any) => ({ sessionBound: r.sessionID === sessionID,
    donorCalls: r.donorCalls, oldMarker: r.oldMarker, summarySha256: hash(r.summary) }));
  assert.equal(receipts.length, 1);
  assert.equal(observed.hookReceipts[0].sessionBound, true);
  assert.equal(observed.hookReceipts[0].donorCalls, 1);
  assert.equal(observed.hookReceipts[0].oldMarker, true);
  assert.equal(observed.storedCompaction, true);
  assert(observed.providerRequests.at(-1)?.containsDonorSummary);
  await api("session.remove", undefined, { sessionID: sessionID! });
  observed.cleanup.sessionRemoved = true;
  observed.pluginSourceSha256 = hash(plugin);
  observed.donorSha256 = hash(await readFile(dep("dist/core/compaction/compaction.js")));
  result = "PASS";
} catch (error) {
  failure = safeError(error);
  observed.failureStack = error instanceof Error ? error.stack?.split("\n").slice(1, 4).map(safeError) : undefined;
} finally {
  if (child && child.exitCode === null) {
    child.kill("SIGTERM");
    await Promise.race([new Promise<void>(resolve => child!.once("exit", () => resolve())), new Promise<void>(resolve => setTimeout(() => { child!.kill("SIGKILL"); resolve(); }, 5000))]);
  }
  observed.cleanup.hostStopped = !child || child.exitCode !== null || child.signalCode !== null;
  if (server) await new Promise<void>(resolve => server!.close(() => resolve()));
  await log?.close();
  const report: any = { experiment: "phase2-installed-compaction-boundary", classification: "single-scoped-boundary-probe",
    result, startedAt, finishedAt: new Date().toISOString(), failure, source, baselineDigest,
    host: "installed OpenCode CLI 2.0.31", transport: "loopback HTTP API + loopback scripted provider + supported git-loaded plugin",
    environment: { platform: process.platform, arch: process.arch, node: process.version }, observed,
    additionalHostedCalls: 0, realInferenceCalls: 0,
    claimBoundary: ["foreign summary-generation subcomponent, not full Pi compaction planner/session-tree parity",
      "actual installed host operation, not a separate SDK-only execution", "trusted native plugin, no sandbox claim"] };
  if (result !== "PASS") report.privateHostLogSha256 = await readFile(join(own, "host.log")).then(hash).catch(() => null);
  const serialized = JSON.stringify(report, (_k, value: any) => typeof value === "string" ? safeError(value) : value, 2) + "\n";
  await output.writeFile(serialized); await output.sync(); await output.close();
  await removeOwned(own);
  console.log(JSON.stringify({ recorded: `evidence/phase2/2026-12-03/${outputName}`, result, failure }));
}
