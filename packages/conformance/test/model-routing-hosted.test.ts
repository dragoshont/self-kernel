/** Fake host only: no network or paid model calls. */
import { expect, it } from "vitest";
import { execFile } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import {
  HOSTED_MANIFEST, exactSessionReadback, inspectContext, inspectInventory, runHosted,
  type CommandResult, type HostedHost,
} from "../../../scripts/experiment-c-hosted-core.js";
import { createRoutingPolicy } from "../../../scripts/experiment-c-router.js";

const inventory = { data: HOSTED_MANIFEST.lanes.map((lane) => ({
  providerID: lane.providerID, modelID: lane.modelID, enabled: true, variants: [{ id: "max" }],
})) };
const route = createRoutingPolicy(HOSTED_MANIFEST, { kind: "task-class" }).select("hosted-terra");
const model = { providerID: route.providerID, id: route.modelID, variant: "max" };
const permissions = [{ action: "*", resource: "*", effect: "deny" }];
const assistant = (m: unknown = model, text = "[4,16]") => ({ type: "assistant", model: m, finish: "stop", content: [{ type: "text", text }] });
const ok = (value: unknown = {}) => ({ code: 0, timedOut: false, stdout: JSON.stringify(value) });

class FakeHost implements HostedHost {
  calls: string[] = [];
  sessions = new Map<string, Record<string, unknown>>();
  next = 0;
  mode = "ok";
  removedWorkspaces: string[] = [];
  async makeWorkspace() { return `/fake/${++this.next}`; }
  async removeWorkspace(path: string) { this.removedWorkspaces.push(path); }
  async command(args: string[], timeout: number): Promise<CommandResult> {
    expect(Number.isFinite(timeout) && timeout > 0).toBe(true);
    const op = args[0] === "--version" ? "version" : args[1]!;
    this.calls.push(op);
    if (op === "version") return { code: 0, timedOut: false, stdout: "opencode v2.0.31\n" };
    if (op === "model.list") return ok(this.mode === "inventory-missing" ? { data: [] } : inventory);
    const id = args[args.indexOf("--param") + 1]?.replace("sessionID=", "");
    if (op === "session.create") {
      if (this.mode === "create-timeout") return { code: null, timedOut: true, stdout: "" };
      const body = JSON.parse(args[args.indexOf("--data") + 1]!);
      const sessionID = `ses_fake${this.next}`;
      this.sessions.set(sessionID, body);
      return ok({ data: { id: sessionID } });
    }
    const session = this.sessions.get(id!);
    if (op === "session.get") return ok({ data: { ...session, permissions: this.mode === "bad-permissions" ? [] : session?.permissions } });
    if (op === "session.prompt") {
      if (this.mode === "prompt-timeout") return { code: null, timedOut: true, stdout: "" };
      return ok();
    }
    if (op === "experimental.session.wait") return ok();
    if (op === "session.context") {
      const effective = session?.model;
      return ok({ data: [...(this.mode === "prior-mismatch" ? [assistant({ ...model, variant: "high" })] : []), assistant(effective), { type: "idle", outcome: "succeeded" }] });
    }
    if (op === "session.remove") {
      if (this.mode === "remove-fail") return { code: 1, timedOut: false, stdout: "" };
      this.sessions.delete(id!);
      return ok();
    }
    throw new Error(`unexpected operation ${op}`);
  }
}
const run = async (host: FakeHost) => {
  const events: Record<string, unknown>[] = [];
  const results = await runHosted(host, { laneTimeoutMs: 5_000, cleanupTimeoutMs: 1_000,
    record: async (event) => { events.push(structuredClone(event)); } });
  return { results, events };
};

it("uses two policies on the same task and removes each session before the next prompt", async () => {
  const host = new FakeHost();
  const { results, events } = await run(host);
  expect(results.map((r) => [r.arm, r.route.providerID, r.route.modelID, r.outcome, r.sessionRemove])).toEqual([
    ["fixed", "github-copilot", "mai-code-2", "pass", "confirmed"],
    ["task-class", "github-copilot", "gpt-6.1-terra", "pass", "confirmed"],
  ]);
  expect(host.calls.filter((call) => call === "session.prompt")).toHaveLength(2);
  expect(host.calls.indexOf("session.remove")).toBeLessThan(host.calls.lastIndexOf("session.create"));
  expect(host.sessions.size).toBe(0);
  expect(events.filter((event) => event.event === "prompt-attempt")).toHaveLength(2);
  expect(events.at(-1)).toMatchObject({ event: "finished", ok: true, promptsAttempted: 2 });
});

it("requires exact host readback, not a deny rule among other rules", async () => {
  expect(exactSessionReadback({ data: { model, permissions } }, route)).toBe(true);
  expect(exactSessionReadback({ data: { model, permissions: [...permissions, { action: "*", resource: "*", effect: "allow" }] } }, route)).toBe(false);
  expect(exactSessionReadback({ data: { model: { ...model, variant: "high" }, permissions } }, route)).toBe(false);
  const host = new FakeHost(); host.mode = "bad-permissions";
  const { results } = await run(host);
  expect(results.every((r) => r.reason === "session-model-or-permissions-readback-mismatch" && r.sessionRemove === "confirmed")).toBe(true);
  expect(host.calls).not.toContain("session.prompt");
});

it("checks every assistant record and rejects missing or wrong variants", () => {
  const context = (entries: unknown[]) => ({ data: [...entries, { type: "idle", outcome: "succeeded" }] });
  expect(inspectContext(context([assistant()]), route)).toMatchObject({ reason: null, taskVerified: true });
  expect(inspectContext(context([assistant({ ...model, variant: "high" }), assistant()]), route).reason).toBe("assistant-model-mismatch-or-absent");
  expect(inspectContext(context([assistant({ ...model, variant: undefined })]), route).reason).toBe("assistant-model-mismatch-or-absent");
  expect(inspectContext(context([]), route).reason).toBe("assistant-model-mismatch-or-absent");
  expect(inspectContext(context([assistant(model, "bad")]), route).reason).toBe("task-result-mismatch");
  expect(inspectContext({ data: [assistant({ ...model, variant: "high" })] }, route)).toMatchObject({ idle: null, allModelsExact: false, models: [{ variant: "high" }] });
});

it("records a host's earlier mismatching assistant despite a correct final one", async () => {
  const host = new FakeHost(); host.mode = "prior-mismatch";
  const { results } = await run(host);
  expect(results.every((r) => r.outcome === "fail" && r.reason === "assistant-model-mismatch-or-absent" && !r.allAssistantModelsExact && r.sessionRemove === "confirmed")).toBe(true);
});

it("retains failed and timed-out results and stops after unconfirmed removal", async () => {
  for (const mode of ["remove-fail", "create-timeout"]) {
    const host = new FakeHost(); host.mode = mode;
    const { results, events } = await run(host);
    expect(results[0]).toMatchObject({ outcome: "fail", sessionRemove: "unconfirmed" });
    expect(results[1]).toMatchObject({ outcome: "unavailable", reason: "prior-session-removal-unconfirmed" });
    expect(host.calls.filter((c) => c === "session.create")).toHaveLength(1);
    expect(events.filter((e) => e.event === "arm-result")).toHaveLength(2);
    expect(events.at(-1)).toMatchObject({ ok: false });
  }
  const host = new FakeHost(); host.mode = "prompt-timeout";
  const { results } = await run(host);
  expect(results.every((r) => r.outcome === "timeout" && r.sessionRemove === "confirmed")).toBe(true);
});

it("rejects unavailable, disabled, ambiguous, or variant-less inventory entries without fallback", async () => {
  expect(inspectInventory(inventory, route)).toBeNull();
  expect(inspectInventory({ data: [] }, route)).toBe("route-unavailable");
  const matching = inventory.data[1]!;
  expect(inspectInventory({ data: [{ ...matching, enabled: false }] }, route)).toBe("route-disabled");
  expect(inspectInventory({ data: [{ ...matching, variants: [] }] }, route)).toBe("variant-unavailable");
  expect(inspectInventory({ data: [matching, matching] }, route)).toBe("route-ambiguous");
  const host = new FakeHost(); host.mode = "inventory-missing";
  const { results } = await run(host);
  expect(results.every((r) => r.outcome === "unavailable" && r.reason === "route-unavailable")).toBe(true);
  expect(host.calls).not.toContain("session.create");
});

it("fails closed and removes the known session if journal writing fails before prompting", async () => {
  const host = new FakeHost();
  const events: string[] = [];
  const results = await runHosted(host, { laneTimeoutMs: 5_000, cleanupTimeoutMs: 1_000, record: async (event) => {
    events.push(String(event.event));
    if (event.event === "prompt-attempt") throw new Error("disk failure");
  } });
  expect(results[0]).toMatchObject({ outcome: "fail", sessionRemove: "confirmed" });
  expect(results[1]).toMatchObject({ outcome: "unavailable", reason: "prior-host-or-report-error" });
  expect(host.calls).not.toContain("session.prompt");
  expect(host.calls).toContain("session.remove");
  expect(events).toContain("arm-result");
});

it("the opt-in CLI persists a private report using only a fake executable", async () => {
  const dir = await mkdtemp(join(tmpdir(), "self-kernel-c-hosted-test-"));
  try {
    const bin = join(dir, "fake-host.cjs");
    const state = join(dir, "state.json");
    const out = join(dir, "report.jsonl");
    const script = `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const op = args[0] === '--version' ? 'version' : args[1];
const state = ${JSON.stringify(state)};
let sessions = fs.existsSync(state) ? JSON.parse(fs.readFileSync(state, 'utf8')) : {};
let result = {};
if (op === 'version') { process.stdout.write('opencode v2.0.31\\n'); process.exit(0); }
if (op === 'model.list') result = ${JSON.stringify(inventory)};
if (op === 'session.create') { const body = JSON.parse(args[args.indexOf('--data') + 1]); const id = 'ses_' + body.model.id; sessions[id] = body; fs.writeFileSync(state, JSON.stringify(sessions)); result = {data:{id}}; }
const id = (args[args.indexOf('--param') + 1] || '').replace('sessionID=', '');
if (op === 'session.get') result = {data:sessions[id]};
if (op === 'session.context') result = {data:[{type:'assistant',model:sessions[id].model,finish:'stop',content:[{type:'text',text:'[4,16]'}]},{type:'idle',outcome:'succeeded'}]};
if (op === 'session.remove') { if (process.env.C_FAKE_REMOVE_FAIL === '1') process.exit(1); delete sessions[id]; fs.writeFileSync(state, JSON.stringify(sessions)); }
process.stdout.write(JSON.stringify(result));
`;
    await writeFile(bin, script);
    await chmod(bin, 0o700);
    const runner = fileURLToPath(new URL("../../../scripts/experiment-c-hosted.ts", import.meta.url));
    await promisify(execFile)(process.execPath, ["--import", "tsx", runner, "--confirm-paid", "--bin", bin, "--out", out, "--lane-timeout-ms", "5000"]);
    const events = (await readFile(out, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
    expect(events.filter((event) => event.event === "session-created")).toHaveLength(2);
    expect(events.filter((event) => event.event === "arm-result").map((event) => event.outcome)).toEqual(["pass", "pass"]);
    expect(events.at(-2)).toMatchObject({ event: "finished", ok: true, promptsAttempted: 2 });
    expect(events.at(-1)).toMatchObject({ event: "settled", ok: true, digestAfter: events[0]?.digestBefore });
    expect((await stat(out)).mode & 0o777).toBe(0o600);
    expect(JSON.parse(await readFile(state, "utf8"))).toEqual({});
    const failedOut = join(dir, "failure.jsonl");
    await expect(promisify(execFile)(process.execPath, ["--import", "tsx", runner, "--confirm-paid", "--bin", bin, "--out", failedOut, "--lane-timeout-ms", "5000"], {
      env: { ...process.env, C_FAKE_REMOVE_FAIL: "1" },
    })).rejects.toThrow();
    const failures = (await readFile(failedOut, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
    expect(failures.filter((event) => event.event === "prompt-attempt")).toHaveLength(1);
    expect(failures.filter((event) => event.event === "arm-result")).toMatchObject([
      { outcome: "fail", sessionRemove: "unconfirmed" },
      { outcome: "unavailable", reason: "prior-session-removal-unconfirmed" },
    ]);
    expect(failures.at(-2)).toMatchObject({ event: "finished", ok: false });
    expect(failures.at(-1)).toMatchObject({ event: "settled", ok: false });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
