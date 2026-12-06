import { describe, expect, it } from "vitest";
import { chmod, lstat, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { request as httpRequest } from "node:http";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { KernelClient } from "../src/client.js";
import { startServer } from "../src/server.js";
import { MAX_BODY_BYTES, SERVICE_PROTOCOL, TOOL_NAMES } from "../src/protocol.js";
import { ephemeralReviewer } from "../../../scripts/independent-host/fixtures.js";
import type { ReviewTaskRequest } from "@self/contracts";

const parent = join(tmpdir(), "opencode");
async function fresh() { await mkdir(parent, { recursive: true }); return mkdtemp(join(parent, "server-wire-test-")); }
async function remove(directory: string) {
  expect(resolve(directory).startsWith(resolve(parent, "server-wire-test-"))).toBe(true);
  const relax = async (path: string): Promise<void> => { const stat = await lstat(path); if (stat.isSymbolicLink()) return;
    if (stat.isDirectory()) { await chmod(path, 0o700); for (const name of await readdir(path)) await relax(join(path, name)); } else if (stat.isFile()) await chmod(path, 0o600); };
  await relax(directory); await rm(directory, { recursive: true, force: true });
}
async function kernelDatabase(directory: string): Promise<string> {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.name === "kernel.db") return join(directory, entry.name);
    if (entry.isDirectory()) { try { return await kernelDatabase(join(directory, entry.name)); } catch { /* continue */ } }
  }
  throw new Error("Kernel database not found");
}
async function actualRows(state: string, runId: string) {
  const path = await kernelDatabase(join(state, "runs", runId)); const db = new DatabaseSync(path, { readOnly: true });
  try { return { transitions: Number(db.prepare("SELECT COUNT(*) AS n FROM transitions WHERE run_id=?").get(runId)!.n),
    consumed: Number(db.prepare("SELECT COUNT(*) AS n FROM approvals WHERE run_id=? AND consumed_at IS NOT NULL").get(runId)!.n) }; }
  finally { db.close(); }
}
async function hostileHostStatus(endpoint: string, token: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const request = httpRequest(new URL(endpoint), { method: "POST", headers: { host: "evil.invalid", authorization: `Bearer ${token}`, "content-type": "application/json" } }, response => {
      response.resume(); response.once("end", () => resolve(response.statusCode!));
    }); request.once("error", reject); request.end("{}");
  });
}

describe("actual MCP wire handshake and owned durable effect", () => {
  it.each(["legacy", "auto"] as const)("negotiates %s MCP then refuses before review and commits once after signed review", async mode => {
    const directory = await fresh(), state = join(directory, "state"), reviewer = ephemeralReviewer("reviewer");
    const server = await startServer({ stateDir: state, reviewerPin: reviewer.pin }); let client: KernelClient | undefined;
    try {
      const token = (await readFile(server.service.workerTokenFile, "utf8")).trim();
      client = await KernelClient.connect({ endpoint: server.endpoint, token, expectedServerId: server.service.serverId, mode });
      expect(client.handshake?.serviceProtocol).toBe(SERVICE_PROTOCOL); expect(client.mcp.getNegotiatedProtocolVersion()).toBeTruthy();
      const run = await client.call("self_kernel_start_run", {}), runId = String(run.runId);
      const proposal = await client.call("self_kernel_prepare", { runId, files: [{ path: "test-trace.txt", content: "controlled wire fixture PASS\n" }] });
      expect(proposal.state).toBe("awaiting_review"); expect(await actualRows(state, runId)).toEqual({ transitions: 0, consumed: 0 });
      const binding = { runId, snapshotDigest: proposal.snapshotDigest, attempt: proposal.attempt };
      await expect(client.call("self_kernel_commit", binding)).rejects.toThrow(); expect(await actualRows(state, runId)).toEqual({ transitions: 0, consumed: 0 });
      const task = proposal.task as unknown as ReviewTaskRequest;
      await client.call("self_kernel_submit_review", { runId, review: reviewer.sign(reviewer.payload(task)) });
      const first = await client.call("self_kernel_commit", binding); expect(first.advanced).toBe(true);
      const again = await client.call("self_kernel_commit", binding); expect(again.alreadyApplied).toBe(true);
      expect(await actualRows(state, runId)).toEqual({ transitions: 1, consumed: 1 });
    } finally { await client?.close(); await server.close(); await remove(directory); }
  });
  it("refuses wrong token/server identity/required profile and hostile Host/Origin without a run effect", async () => {
    const directory = await fresh(), server = await startServer({ stateDir: join(directory, "state") });
    try {
      const token = (await readFile(server.service.workerTokenFile, "utf8")).trim();
      await expect(KernelClient.connect({ endpoint: server.endpoint, token: "x".repeat(43), expectedServerId: server.service.serverId })).rejects.toThrow();
      await expect(KernelClient.connect({ endpoint: server.endpoint, token, expectedServerId: "00000000-0000-4000-8000-000000000000" })).rejects.toThrow();
      await expect(KernelClient.connect({ endpoint: server.endpoint, token, expectedServerId: server.service.serverId, requiredProfiles: ["C3"] })).rejects.toThrow();
      expect(await hostileHostStatus(server.endpoint, token)).toBe(403);
      expect((await fetch(server.endpoint, { method: "POST", headers: { origin: "https://evil.invalid", authorization: `Bearer ${token}` } })).status).toBe(403);
      expect((await fetch(new URL("/admin/revoke", server.endpoint), { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify({ reviewerId: "reviewer" }) })).status).toBe(401);
    } finally { await server.close(); await remove(directory); }
  });
  it("exposes the same tools over the real stdio bridge with no model or global config", async () => {
    const directory = await fresh(), state = join(directory, "state"), server = await startServer({ stateDir: state });
    const client = new Client({ name: "stdio-wire-test", version: "0.1.0" });
    try {
      const connection = join(state, "connection.json"); await writeFile(connection, JSON.stringify({ serviceProtocol: SERVICE_PROTOCOL, serverId: server.service.serverId, endpoint: server.endpoint, workerTokenFile: "worker.token" }), { mode: 0o600 });
      const bridge = fileURLToPath(new URL("../dist/opencode-stdio.js", import.meta.url));
      const transport = new StdioClientTransport({ command: process.execPath, args: [bridge, "--connection", connection], env: { PATH: process.env.PATH ?? "", TMPDIR: process.env.TMPDIR ?? "", TSX_DISABLE_CACHE: "1" } });
      await client.connect(transport, { timeout: 15_000 });
      expect((await client.listTools()).tools.map(tool => tool.name).sort()).toEqual([...TOOL_NAMES].sort());
      const result = await client.callTool({ name: "self_kernel_handshake", arguments: { serviceProtocol: SERVICE_PROTOCOL, nonce: "stdio-controlled-nonce", requiredProfiles: ["C1", "C2"] } });
      expect(result.isError).not.toBe(true); expect(result.structuredContent?.serverId).toBe(server.service.serverId);
    } finally { await client.close(); await server.close(); await remove(directory); }
  });
  it("clean HTTP server restart preserves identity, credentials and one protected effect", async () => {
    const directory = await fresh(), state = join(directory, "state"), reviewer = ephemeralReviewer("reviewer");
    let server = await startServer({ stateDir: state, reviewerPin: reviewer.pin }), client: KernelClient | undefined;
    try {
      const identity = server.service.serverId, token = (await readFile(server.service.workerTokenFile, "utf8")).trim();
      client = await KernelClient.connect({ endpoint: server.endpoint, token, expectedServerId: identity });
      const runId = String((await client.call("self_kernel_start_run", {})).runId);
      const proposal = await client.call("self_kernel_prepare", { runId, files: [{ path: "test-trace.txt", content: "restart fixture PASS\n" }] });
      await client.call("self_kernel_submit_review", { runId, review: reviewer.sign(reviewer.payload(proposal.task as ReviewTaskRequest)) });
      const binding = { runId, snapshotDigest: proposal.snapshotDigest, attempt: proposal.attempt };
      await client.call("self_kernel_commit", binding); await client.close(); client = undefined; await server.close();
      server = await startServer({ stateDir: state, reviewerPin: reviewer.pin });
      expect(server.service.serverId).toBe(identity); expect((await readFile(server.service.workerTokenFile, "utf8")).trim()).toBe(token);
      client = await KernelClient.connect({ endpoint: server.endpoint, token, expectedServerId: identity });
      expect((await client.call("self_kernel_commit", binding)).alreadyApplied).toBe(true);
      expect(await actualRows(state, runId)).toEqual({ transitions: 1, consumed: 1 });
    } finally { await client?.close(); await server.close(); await remove(directory); }
  });
  it("refuses an oversized authenticated raw HTTP body before a protected effect", async () => {
    const directory = await fresh(), state = join(directory, "state"), server = await startServer({ stateDir: state });
    let client: KernelClient | undefined;
    try {
      const token = (await readFile(server.service.workerTokenFile, "utf8")).trim();
      client = await KernelClient.connect({ endpoint: server.endpoint, token, expectedServerId: server.service.serverId });
      const runId = String((await client.call("self_kernel_start_run", {})).runId), bytes = Buffer.from("x".repeat(MAX_BODY_BYTES + 1));
      const status = await new Promise<number>((resolve, reject) => {
        const request = httpRequest(new URL(server.endpoint), { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "content-length": String(bytes.length) } }, response => {
          response.resume(); response.once("end", () => resolve(response.statusCode!));
        }); request.once("error", reject); request.end(bytes);
      });
      expect(status).toBe(413); expect(await actualRows(state, runId)).toEqual({ transitions: 0, consumed: 0 });
    } finally { await client?.close(); await server.close(); await remove(directory); }
  });
});
