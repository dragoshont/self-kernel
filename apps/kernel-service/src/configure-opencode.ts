#!/usr/bin/env node
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { lstat, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readConnection } from "./client.js";
const index = process.argv.indexOf("--connection"), input = index >= 0 ? process.argv[index + 1] : ".self-kernel-server/connection.json";
if (!input) throw new Error("Connection file required");
const connectionFile = resolve(input); await readConnection(connectionFile); // Validate local identity/credential path, never print the credential.
const name = "self-kernel", configPath = resolve("opencode.json"), existing = await lstat(configPath).catch(() => null);
if (existing) {
  if (!existing.isFile() || existing.isSymbolicLink()) throw new Error("Unsafe existing project configuration");
  const config = JSON.parse(await readFile(configPath, "utf8"));
  if (config.mcp?.servers?.[name] || config.mcp?.[name]) throw new Error("Project already has a self-kernel MCP entry; inspect it instead of silently replacing it");
}
const bridge = fileURLToPath(new URL("./opencode-stdio.js", import.meta.url));
const child = await promisify(execFile)("opencode", ["mcp", "add", name, "--", process.execPath, bridge, "--connection", connectionFile], { cwd: process.cwd(), timeout: 30_000, maxBuffer: 1024 * 1024 });
// The installed CLI's unqualified MCP listing may address its global location.
// Initialize and query the explicitly configured project instead of treating a
// successful file write as proof of a connected native client.
const query = `?location[directory]=${encodeURIComponent(process.cwd())}`;
await promisify(execFile)("opencode", ["api", "get", "/api/agent" + query], { timeout: 30_000, maxBuffer: 4 * 1024 * 1024 });
let status: any, connectionRequested = false;
const deadline = Date.now() + 20_000;
while (Date.now() < deadline) {
  const listed = await promisify(execFile)("opencode", ["api", "get", "/api/mcp" + query], { timeout: 30_000, maxBuffer: 4 * 1024 * 1024 });
  status = JSON.parse(listed.stdout).data?.find((server: any) => server.name === name);
  if (status?.status?.status === "connected") break;
  if (status && !connectionRequested) {
    connectionRequested = true;
    await promisify(execFile)("opencode", ["api", "post", `/api/experimental/mcp/${encodeURIComponent(name)}/connect` + query], { timeout: 30_000, maxBuffer: 4 * 1024 * 1024 });
  }
  await new Promise(resolve => setTimeout(resolve, 100));
}
if (status?.status?.status !== "connected") throw new Error("Project MCP entry was written but the native client did not connect; inspect the project Location");
console.log(JSON.stringify({ configured: true, connected: true, projectOnly: true, name, configFile: "opencode.json", noCredentialInConfig: true }));
if (child.stderr.trim()) console.error("OpenCode CLI returned a diagnostic; project configuration was preserved by its native command.");
