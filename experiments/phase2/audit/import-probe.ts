/** Resolution and network-attempt observations, not an OS confinement mechanism. */
import { registerHooks } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { realpath, readFile } from "node:fs/promises";
import { dirname, relative, resolve } from "node:path";
import { createHash } from "node:crypto";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const mode = process.argv[2];
const entries: Record<string, string> = {
  "pi-compaction": resolve(root, "node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/compaction.js"),
  "pi-loop": resolve(root, "node_modules/@earendil-works/pi-agent-core/dist/agent-loop.js"),
};
if (!(mode! in entries)) throw new Error("probe mode required");
const entry = await realpath(entries[mode!]!);
const edges: Array<{ parent?: string; specifier: string; url: string }> = [];
let fetchAttempts = 0;
globalThis.fetch = async () => { fetchAttempts++; throw new Error("network disabled in import probe"); };
const hook = registerHooks({ resolve(specifier, context, next) {
  const result = next(specifier, context);
  edges.push({ parent: context.parentURL, specifier, url: result.url });
  return result;
} });
let error: string | null = null;
try { await import(pathToFileURL(entry).href); }
catch (failure) { error = failure instanceof Error ? failure.message : String(failure); }
finally { hook.deregister(); }
const local = (url: string) => {
  if (!url.startsWith("file:")) return url;
  const path = fileURLToPath(url);
  const marker = "/node_modules/";
  return path.includes(marker) ? "<deps>/" + path.slice(path.indexOf(marker) + marker.length) : "<source>/" + relative(root, path);
};
const modules = [...new Set(edges.map(edge => local(edge.url)))].sort();
const packages = [...new Set(modules.map(p => p.match(/^<deps>\/((?:@[^/]+\/)?[^/]+)/u)?.[1]).filter(Boolean))].sort();
const sha256 = createHash("sha256").update(await readFile(entry)).digest("hex");
console.log(JSON.stringify({ mode, entrySha256: sha256, error, fetchAttempts,
  resolvedModuleCount: modules.length, packages, modules,
  loadsCodingAgentSession: modules.some(p => p.includes("pi-coding-agent/dist/core/agent-session")),
  loadsCodingAgentUI: modules.some(p => p.includes("pi-coding-agent/dist/modes/interactive")),
  claimBoundary: "module resolution and trapped fetch attempts only; no hostile-code sandbox or function-call proof" }, null, 2));
