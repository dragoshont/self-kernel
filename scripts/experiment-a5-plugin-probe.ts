/** Model-free isolated diagnostic; never uses the operator's auth directory. */
import { chmod, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { api, startHost, stopHost, type IsolatedHost } from "./experiment-a4.js";
import { A4_MODEL, A4_PERMISSION_ACTION, A4_PERMISSION_RESOURCE, inspectA4PluginInventory } from "./experiment-a4-protocol.js";

const root = await mkdtemp(join(tmpdir(), "a5-plugin-probe-"));
const placement = process.argv[2] === "--git" ? "git" : "local";
let host: IsolatedHost | null = null;
let session: string | null = null;
try {
  const started = await startHost({ mode: "host-preflight", outPath: "", keep: false, confirmHosted: false,
    bin: "opencode", liveTimeoutMs: 10_000, isolatedXdgRoot: null, server: null, pluginPlacement: placement }, root, join(root, "gateway.sock"));
  host = started.host;
  const inventory = async () => {
    const inspection = inspectA4PluginInventory(await api(host!, "plugin.list", undefined, { "location[directory]": host!.workspace }), started.plugin.spec, started.plugin.directory);
    return { idCount: inspection.idCount, state: inspection.state, sourceType: inspection.sourceType, exact: inspection.exact };
  };
  const before = await inventory();
  const response = await api(host, "session.create", { title: "A5 no-prompt plugin diagnostic", agent: "build",
    location: { directory: host.workspace }, model: A4_MODEL, permissions: [
      { action: "*", resource: "*", effect: "deny" },
      { action: A4_PERMISSION_ACTION, resource: A4_PERMISSION_RESOURCE, effect: "allow" },
    ] });
  const value = response && typeof response === "object" && "data" in response ? (response as { data: unknown }).data : response;
  session = value && typeof value === "object" && "id" in value && typeof value.id === "string" ? value.id : null;
  const after = await inventory();
  let afterAgents = null;
  let afterSynthetic = null;
  if (!process.argv.includes("--minimal")) {
    await api(host, "agent.list", undefined, { "location[directory]": host.workspace });
    afterAgents = await inventory();
  }
  if (session && !process.argv.includes("--minimal")) {
    await api(host, "session.synthetic", { text: "A5 no-prompt initialization probe", resume: false }, { sessionID: session });
    await api(host, "session.context", undefined, { sessionID: session });
    afterSynthetic = await inventory();
  }
  let delayed = await inventory();
  let inventoryChecks = 1;
  while (!delayed.exact && inventoryChecks < 24) {
    await new Promise((resolveWait) => setTimeout(resolveWait, 250));
    delayed = await inventory();
    inventoryChecks += 1;
  }
  let afterCheck = null;
  let checkSucceeded: boolean | null = null;
  if (placement === "git" && !process.argv.includes("--minimal")) {
    checkSucceeded = await api(host, "plugin.check", { target: started.plugin.spec }, { "location[directory]": host.workspace }).then(() => true).catch(() => false);
    afterCheck = await inventory();
  }
  console.log(JSON.stringify({ placement, before, afterSessionCreate: after, afterAgents, afterSynthetic, delayed, inventoryChecks, afterCheck, checkSucceeded, sessionCreated: !!session,
    modelDispatched: false, toolExecuted: false, sharedAuthUsed: false }));
} finally {
  if (host && session) await api(host, "session.remove", undefined, { sessionID: session }).catch(() => undefined);
  await stopHost(host);
  const writable = async (directory: string): Promise<void> => {
    await chmod(directory, 0o700);
    for (const entry of await readdir(directory, { withFileTypes: true })) if (entry.isDirectory()) await writable(join(directory, entry.name));
  };
  await writable(root).catch(() => undefined);
  await rm(root, { recursive: true, force: true });
}
