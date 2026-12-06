#!/usr/bin/env node
import { readFile, lstat, open, rename } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { startServer } from "./server.js";
import { PublicReviewerPinSchema, SERVICE_PROTOCOL, type ConnectionFile } from "./protocol.js";
const value = (flag: string, fallback?: string) => { const index = process.argv.indexOf(flag); return index >= 0 ? process.argv[index + 1] : fallback; };
if (process.argv.includes("--help")) {
  console.log("Usage: self-kernel-server [--state-dir .self-kernel-server] [--port 3900] [--reviewer-pin public-pin.json]\nLocal loopback only. Credentials remain in private state files. No model/provider execution.");
} else {
  const stateDir = resolve(value("--state-dir", ".self-kernel-server")!), port = Number(value("--port", "3900"));
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("Invalid port");
  const pinFile = value("--reviewer-pin"), reviewerPin = pinFile ? PublicReviewerPinSchema.parse(JSON.parse(await readFile(pinFile, "utf8"))) : undefined;
  const server = await startServer({ stateDir, port, ...(reviewerPin ? { reviewerPin } : {}) });
  const path = join(stateDir, "connection.json"), temporary = join(stateDir, `.connection-${server.service.instanceId}.tmp`);
  try {
    const current = await lstat(path).catch(() => null);
    if (current) { if (!current.isFile() || current.isSymbolicLink()) throw new Error("Unsafe existing connection file");
      const old = JSON.parse(await readFile(path, "utf8")); if (old.serverId !== server.service.serverId) throw new Error("Unowned existing connection file"); }
    const connection: ConnectionFile = { serviceProtocol: SERVICE_PROTOCOL, serverId: server.service.serverId, endpoint: server.endpoint, workerTokenFile: basename(server.service.workerTokenFile) };
    const file = await open(temporary, "wx", 0o600); try { await file.writeFile(JSON.stringify(connection, null, 2) + "\n"); await file.sync(); } finally { await file.close(); }
    await rename(temporary, path);
    console.log(JSON.stringify({ event: "self-kernel.ready", endpoint: server.endpoint, serverId: server.service.serverId, connectionFile: path, credentialValuesPrinted: false }));
    const close = async () => { await server.close(); };
    process.once("SIGTERM", () => { void close(); }); process.once("SIGINT", () => { void close(); });
  } catch (error) { await server.close(); throw error; }
}
