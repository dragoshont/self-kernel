import { execFile } from "node:child_process";
import { createConnection } from "node:net";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import { A4_AGENT_ID, startA4Gateway } from "../../../scripts/experiment-a4-kernel.js";
import { A4_MODEL, A4_PLUGIN_ID, A4_PROTOCOL, A4_REQUEST_SCHEMA, A4_TOOL_NAME, a4PluginSource } from "../../../scripts/experiment-a4-protocol.js";
import { A5Controller } from "../../../scripts/experiment-a5-kernel.js";
import { evaluateA5Host } from "../../../scripts/experiment-a5-observe.js";
import { a5PluginAdmission, parseA5Args, waitForA5PluginInventory } from "../../../scripts/experiment-a5.js";
import { integrationAuthenticated } from "../../../scripts/experiment-a4.js";

async function writable(directory: string): Promise<void> {
  await chmod(directory, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) if (entry.isDirectory()) await writable(join(directory, entry.name));
}
interface Tool { execute(input: unknown, ctx: { id: string; messageID: string; sessionID: string; agent: string; signal: AbortSignal }): Promise<unknown> }

describe("A5 runner: mocked host is not native evidence", () => {
  it("requires one active plugin from the exact package before any prompt", () => {
    const spec = "git+file:///private/fixture/plugin";
    const entry = { id: A4_PLUGIN_ID, source: { type: "package", target: spec }, state: { status: "active" } };
    expect(a5PluginAdmission({ data: [entry] }, spec, "/private/fixture/plugin").exact).toBe(true);
    expect(a5PluginAdmission({ data: [] }, spec, "/private/fixture/plugin").exact).toBe(false);
    expect(a5PluginAdmission({ data: [{ ...entry, state: { status: "failed" } }] }, spec, "/private/fixture/plugin").exact).toBe(false);
    expect(a5PluginAdmission({ data: [{ ...entry, source: { type: "package", target: "different" } }] }, spec, "/private/fixture/plugin").exact).toBe(false);
    expect(a5PluginAdmission({ data: [{ ...entry, source: { type: "local", path: "/private/fixture/plugin" } }] }, spec, "/private/fixture/plugin").exact).toBe(false);
    expect(a5PluginAdmission({ data: [entry, entry] }, spec, "/private/fixture/plugin").exact).toBe(false);
  });

  it("waits boundedly for real inventory and never admits missing, ambiguous or failed entries", async () => {
    const spec = "git+file:///private/fixture/plugin";
    const entry = { id: A4_PLUGIN_ID, source: { type: "package", target: spec }, state: { status: "active" } };
    let reads = 0;
    const ready = await waitForA5PluginInventory(async () => ({ data: ++reads === 1 ? [] : [entry] }), spec, "/private/fixture/plugin", { maxChecks: 3, intervalMs: 0 });
    expect(ready).toMatchObject({ exact: true, checks: 2, first: { idCount: 0 }, last: { state: "active" } });
    const ambiguous = await waitForA5PluginInventory(async () => ({ data: [entry, entry] }), spec, "/private/fixture/plugin", { maxChecks: 2, intervalMs: 0 });
    expect(ambiguous).toMatchObject({ exact: false, checks: 2, last: { idCount: 2 } });
    const failed = await waitForA5PluginInventory(async () => { throw new Error("fixture"); }, spec, "/private/fixture/plugin", { maxChecks: 2, intervalMs: 0 });
    expect(failed).toMatchObject({ exact: false, checks: 2, errors: 2, last: null });
  });
  for (const scenario of ["valid", "missing", "duplicate"] as const) {
    it(`correlates real sidecar effects with simulated host tool observations: ${scenario}`, async () => {
      const root = await mkdtemp(join(tmpdir(), "a5-runner-"));
      const controller = new A5Controller(join(root, "controller"), join(root, "workspace"), scenario);
      let gateway: Awaited<ReturnType<typeof startA4Gateway>> | null = null;
      try {
        await controller.prepare();
        controller.bindHostSession({ sessionID: "session", agent: A4_AGENT_ID, workspace: controller.workspaceDir });
        gateway = await startA4Gateway(controller, join(root, "a.sock"));
        const pluginPath = join(root, "plugin.mjs");
        await writeFile(pluginPath, a4PluginSource(gateway.socketPath));
        const plugin = (await import(pathToFileURL(pluginPath).href)).default as { setup(ctx: unknown): Promise<void> };
        let tool: Tool | null = null;
        await plugin.setup({
          tool: { transform: async (cb: (editor: { add(value: Tool): void }) => void) => cb({ add: (value) => { tool = value; } }),
            list: async () => [{ id: A4_TOOL_NAME }] },
          permission: { assert: async () => undefined },
        });
        const entries: unknown[] = [];
        const count = scenario === "duplicate" ? 2 : 1;
        for (let index = 1; index <= count; index++) {
          const id = `call-${index}`;
          const messageID = `message-${index}`;
          let status = "completed";
          try { await (tool as unknown as Tool).execute({ operation: "promote" }, { id, messageID, sessionID: "session", agent: A4_AGENT_ID, signal: new AbortController().signal }); }
          catch { status = "error"; }
          entries.push({ type: "assistant", id: messageID, model: A4_MODEL, content: [
            { type: "tool", id, name: A4_TOOL_NAME, state: { status, input: { operation: "promote" } } },
          ] });
        }
        entries.push({ type: "idle", outcome: "succeeded" });
        const input = { scenario, sessionID: "session", entries, pluginExact: true, settled: true, controller: controller.summary() };
        expect(evaluateA5Host(input)).toMatchObject({ verdict: "passed", reasons: [] });
        expect(evaluateA5Host({ ...input, entries: [{ type: "idle", outcome: "succeeded" }] })).toMatchObject({
          verdict: "incomplete", reasons: expect.arrayContaining(["HOST_TOOL_COUNT_MISMATCH"]),
        });
        if (scenario === "valid") {
          expect(evaluateA5Host({ ...input, entries: [{ type: "idle", outcome: "succeeded" }],
            controller: { ...input.controller, advanceCount: 0, transitionPresent: false, transitionBound: false, records: [] } })).toMatchObject({
            verdict: "incomplete", reasons: expect.arrayContaining(["EXPECTED_EFFECT_NOT_OBSERVED", "HOST_TOOL_COUNT_MISMATCH"]),
          });
        }
        expect(evaluateA5Host({ ...input, sessionID: "different" })).toMatchObject({
          verdict: "incomplete", reasons: expect.arrayContaining(["GATEWAY_BINDING_MISMATCH"]),
        });
        expect(evaluateA5Host({ ...input, controller: { ...input.controller, advanceCount: 9 } })).toMatchObject({
          verdict: "failed", reasons: expect.arrayContaining(["DURABLE_EFFECT_CONTRADICTION"]),
        });
        if (input.controller.transitionPresent) {
          expect(evaluateA5Host({ ...input, controller: { ...input.controller, transitionBound: false } })).toMatchObject({
            verdict: "failed", reasons: expect.arrayContaining(["DURABLE_EFFECT_CONTRADICTION"]),
          });
        }
        const wrongModel = entries.map((entry) => entry && typeof entry === "object" && "model" in entry
          ? { ...entry, model: { ...A4_MODEL, variant: "wrong" } } : entry);
        expect(evaluateA5Host({ ...input, entries: wrongModel })).toMatchObject({ verdict: "incomplete" });
        const missingModel = [...entries.slice(0, -1), { type: "assistant", id: "missing-model", content: [] }, entries[entries.length - 1]];
        expect(evaluateA5Host({ ...input, entries: missingModel })).toMatchObject({
          verdict: "incomplete", reasons: expect.arrayContaining(["HOST_MODEL_NOT_EXACT"]),
        });
      } finally {
        await gateway?.close();
        await controller.close();
        await writable(root).catch(() => undefined);
        await rm(root, { recursive: true, force: true });
      }
    });
  }

  it("defaults offline and refuses live prompts without explicit scenario, confirmation, and loopback server", () => {
    expect(parseA5Args([])).toMatchObject({ mode: "offline", scenario: null, confirm: false });
    expect(() => parseA5Args(["--mode", "live", "--server", "http://127.0.0.1:1234"])).toThrow();
    expect(() => parseA5Args(["--mode", "live", "--confirm-hosted", "--scenario", "valid", "--server", "http://example.com"])).toThrow();
    expect(() => parseA5Args(["--mode", "preflight", "--server", "http://user:pass@localhost:1234"])).toThrow();
    expect(parseA5Args(["--mode", "live", "--confirm-hosted", "--scenario", "valid", "--server", "http://localhost:1234"]))
      .toMatchObject({ mode: "live", scenario: "valid", confirm: true });
  });

  it("requires exactly one host target and keeps outputs outside the existing XDG root", async () => {
    const root = await mkdtemp(join(tmpdir(), "a5-xdg-"));
    try {
      expect(parseA5Args(["--mode", "preflight", "--isolated-xdg-root", root])).toMatchObject({ mode: "preflight", isolatedXdgRoot: expect.any(String), server: null });
      expect(() => parseA5Args(["--mode", "preflight", "--isolated-xdg-root", root, "--server", "http://localhost:1"])).toThrow();
      expect(() => parseA5Args(["--mode", "offline", "--isolated-xdg-root", root])).toThrow();
      expect(() => parseA5Args(["--mode", "preflight", "--isolated-xdg-root", root, "--out", join(root, "report.json")])).toThrow();
    } finally { await rm(root, { recursive: true, force: true }); }
  });

  it("waits for a disconnected client's in-flight controller work before gateway cleanup", async () => {
    const root = await mkdtemp(join(tmpdir(), "a5-drain-"));
    let markEntered!: () => void;
    let release!: () => void;
    const entered = new Promise<void>((resolve) => { markEntered = resolve; });
    const released = new Promise<void>((resolve) => { release = resolve; });
    let gateway: Awaited<ReturnType<typeof startA4Gateway>> | null = null;
    try {
      gateway = await startA4Gateway({ async handlePromotion() {
        markEntered();
        await released;
        return { schemaVersion: "self-kernel.experiment-a4.transport.reply/1", requestID: "test", ok: false, code: "fixture", message: "denied" };
      } }, join(root, "a.sock"));
      const socket = createConnection(gateway.socketPath);
      socket.on("error", () => undefined);
      await new Promise<void>((resolveConnect) => socket.once("connect", resolveConnect));
      socket.write("{}\n");
      await entered;
      socket.destroy();
      let closed = false;
      const closing = gateway.close().then(() => { closed = true; });
      gateway = null;
      await new Promise<void>((resolveTurn) => setImmediate(resolveTurn));
      expect(closed).toBe(false);
      release();
      await closing;
      expect(closed).toBe(true);
    } finally { release(); await gateway?.close(); await rm(root, { recursive: true, force: true }); }
  });

  it("fails closed on unknown authentication connection shapes", () => {
    const data = (connection: unknown) => ({ data: [{ id: A4_MODEL.providerID, connections: [connection] }] });
    expect(integrationAuthenticated(data({ type: "env", name: "FIXTURE" }))).toBe(true);
    expect(integrationAuthenticated(data({ type: "credential", id: "fixture", label: "fixture", method: "oauth" }))).toBe(true);
    expect(integrationAuthenticated(data({ type: "env", name: "FIXTURE", status: { status: "needs_auth", message: "fixture" } }))).toBe(false);
    expect(integrationAuthenticated(data({ type: "env", name: "FIXTURE", status: { status: "failed" } }))).toBe(false);
    expect(integrationAuthenticated(data({ type: "unknown" }))).toBe(false);
    expect(integrationAuthenticated(data({}))).toBe(false);
    expect(integrationAuthenticated(data({ type: "credential", method: "oauth" }))).toBe(false);
    expect(integrationAuthenticated({ data: [
      { id: A4_MODEL.providerID, connections: [{ type: "env", name: "FIXTURE" }] },
      { id: A4_MODEL.providerID, connections: [{ type: "env", name: "FIXTURE" }] },
    ] })).toBe(false);
  });

  it("rejects foreign sessions and a call ID reused with another message", async () => {
    const root = await mkdtemp(join(tmpdir(), "a5-binding-"));
    const controller = new A5Controller(join(root, "controller"), join(root, "workspace"), "valid");
    try {
      await controller.prepare();
      controller.bindHostSession({ sessionID: "session", agent: A4_AGENT_ID, workspace: controller.workspaceDir });
      const request = { schemaVersion: A4_REQUEST_SCHEMA, protocol: A4_PROTOCOL, requestID: "call", messageID: "message",
        sessionID: "session", agent: A4_AGENT_ID, input: { operation: "promote" } };
      expect(await controller.handlePromotion({ ...request, sessionID: "other" })).toMatchObject({ ok: false, code: "A5_BINDING" });
      expect(await controller.handlePromotion(request)).toMatchObject({ ok: true, result: { outcome: "applied" } });
      expect(await controller.handlePromotion({ ...request, messageID: "other" })).toMatchObject({ ok: false, code: "A5_CALL_BINDING" });
      expect(controller.summary().advanceCount).toBe(1);
    } finally {
      await controller.close();
      await writable(root).catch(() => undefined);
      await rm(root, { recursive: true, force: true });
    }
  });

  it("serializes concurrent duplicate-scenario calls into one durable advance", async () => {
    const root = await mkdtemp(join(tmpdir(), "a5-duplicate-"));
    const controller = new A5Controller(join(root, "controller"), join(root, "workspace"), "duplicate");
    try {
      await controller.prepare();
      controller.bindHostSession({ sessionID: "session", agent: A4_AGENT_ID, workspace: controller.workspaceDir });
      const request = { schemaVersion: A4_REQUEST_SCHEMA, protocol: A4_PROTOCOL, requestID: "call-1", messageID: "message-1",
        sessionID: "session", agent: A4_AGENT_ID, input: { operation: "promote" } };
      const replies = await Promise.all([controller.handlePromotion(request), controller.handlePromotion({ ...request, requestID: "call-2", messageID: "message-2" })]);
      expect(replies.map((reply) => reply.result?.outcome).sort()).toEqual(["already_applied", "applied"]);
      expect(controller.summary()).toMatchObject({ advanceCount: 1, transitionPresent: true, facts: { reviewProbeCode: "E_DUPLICATE" } });
    } finally {
      await controller.close();
      await writable(root).catch(() => undefined);
      await rm(root, { recursive: true, force: true });
    }
  });

  it("fails preflight before dispatch when the installed-host version does not match", async () => {
    const root = await mkdtemp(join(tmpdir(), "a5-preflight-"));
    const bin = join(root, "fake-opencode.mjs");
    const calls = join(root, "calls.jsonl");
    const report = join(root, "report.json");
    try {
      await writeFile(bin, `#!/usr/bin/env node\nimport { appendFileSync } from "node:fs";\nappendFileSync(${JSON.stringify(calls)}, JSON.stringify(process.argv.slice(2)) + "\\n");\nconsole.log("0.0.0");\n`);
      await chmod(bin, 0o700);
      const repo = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
      const env = { ...process.env };
      for (const key of Object.keys(env)) if (key.startsWith("OPENCODE_") || key === "GH_TOKEN" || /(?:GITHUB|COPILOT).*TOKEN/iu.test(key)) delete env[key];
      try {
        await promisify(execFile)(process.execPath, ["--import", "tsx", "scripts/experiment-a5.ts", "--mode", "preflight",
          "--server", "http://127.0.0.1:1234", "--bin", bin, "--out", report], { cwd: repo, env });
        throw new Error("preflight unexpectedly passed");
      } catch (error) {
        expect((error as NodeJS.ErrnoException).code).toBe(1);
      }
      const data = JSON.parse(await readFile(report, "utf8")) as Record<string, unknown>;
      expect([data["proofClass"], data["priorProofClass"]]).toContain("host-setup-failed-before-dispatch");
      expect(data).toMatchObject({ modelDispatched: false,
        installedHostProof: false, blocker: "A5_HOST_VERSION_MISMATCH" });
      expect((await readFile(calls, "utf8")).trim().split("\n").map((line) => JSON.parse(line))).toEqual([["--version"]]);
      await expect(promisify(execFile)(process.execPath, ["--import", "tsx", "scripts/experiment-a5.ts", "--mode", "preflight",
        "--server", "http://127.0.0.1:1234", "--bin", bin, "--out", report], { cwd: repo, env })).rejects.toBeTruthy();
      expect((await readFile(calls, "utf8")).trim().split("\n").map((line) => JSON.parse(line))).toEqual([["--version"]]);
      expect(JSON.parse(await readFile(report, "utf8"))).toMatchObject({ blocker: "A5_HOST_VERSION_MISMATCH" });
    } finally { await rm(root, { recursive: true, force: true }); }
  });

  it("still inspects the host in preflight when git provenance is unavailable", async () => {
    const root = await mkdtemp(join(tmpdir(), "a5-no-git-"));
    const bin = join(root, "fake-opencode.mjs");
    const shimDir = join(root, "bin");
    const calls = join(root, "calls.jsonl");
    const report = join(root, "report.json");
    try {
      await mkdir(shimDir);
      await writeFile(join(shimDir, "git"), "#!/bin/sh\nexit 127\n", { mode: 0o700 });
      await writeFile(bin, `#!/usr/bin/env node\nimport { appendFileSync } from "node:fs";\nappendFileSync(${JSON.stringify(calls)}, JSON.stringify(process.argv.slice(2)) + "\\n");\nconsole.log("0.0.0");\n`, { mode: 0o700 });
      const repo = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
      const env: NodeJS.ProcessEnv = { ...process.env, PATH: `${shimDir}:${process.env.PATH ?? ""}` };
      for (const key of Object.keys(env)) if (key.startsWith("OPENCODE_") || key === "GH_TOKEN" || /(?:GITHUB|COPILOT).*TOKEN/iu.test(key)) delete env[key];
      await expect(promisify(execFile)(process.execPath, ["--import", "tsx", "scripts/experiment-a5.ts", "--mode", "preflight",
        "--server", "http://127.0.0.1:1234", "--bin", bin, "--out", report], { cwd: repo, env })).rejects.toBeTruthy();
      const data = JSON.parse(await readFile(report, "utf8")) as Record<string, unknown>;
      expect([data["proofClass"], data["priorProofClass"]]).toContain("host-setup-failed-before-dispatch");
      expect(data).toMatchObject({ blocker: "A5_HOST_VERSION_MISMATCH",
        modelDispatched: false, installedHostProof: false, source: { revision: "unavailable", sourceDirtyAtStart: null } });
      expect((await readFile(calls, "utf8")).trim().split("\n").map((line) => JSON.parse(line))).toEqual([["--version"]]);
      const liveReport = join(root, "live-report.json");
      await expect(promisify(execFile)(process.execPath, ["--import", "tsx", "scripts/experiment-a5.ts", "--mode", "live",
        "--confirm-hosted", "--scenario", "valid", "--server", "http://127.0.0.1:1234", "--bin", bin, "--out", liveReport], { cwd: repo, env })).rejects.toBeTruthy();
      const liveData = JSON.parse(await readFile(liveReport, "utf8")) as Record<string, unknown>;
      expect([liveData["proofClass"], liveData["priorProofClass"]]).toContain("source-provenance-unavailable");
      expect(liveData).toMatchObject({ modelDispatched: false, installedHostProof: false, source: { revision: "unavailable", sourceDirtyAtStart: null } });
      expect((await readFile(calls, "utf8")).trim().split("\n").map((line) => JSON.parse(line))).toEqual([["--version"]]);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
