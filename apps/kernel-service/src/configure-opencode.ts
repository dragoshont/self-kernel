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
console.log(JSON.stringify({ configured: true, projectOnly: true, name, configFile: "opencode.json", noCredentialInConfig: true }));
if (child.stderr.trim()) console.error("OpenCode CLI returned a diagnostic; project configuration was preserved by its native command.");
