#!/usr/bin/env node
import { serveStdio, StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { KernelClient } from "./client.js";
import { makeMcpServer } from "./mcp.js";
import { MAX_BODY_BYTES } from "./protocol.js";
const index = process.argv.indexOf("--connection"), path = index >= 0 ? process.argv[index + 1] : undefined;
if (!path) { console.error("Usage: self-kernel-opencode --connection <private connection.json>"); process.exitCode = 1; }
else {
  let client: KernelClient | undefined;
  try {
    client = await KernelClient.fromConnection(path);
    const connected = client;
    const transport = new StdioServerTransport(process.stdin, process.stdout, { maxBufferSize: MAX_BODY_BYTES });
    const handle = serveStdio(() => makeMcpServer((name, args, signal) => connected.call(name, args, signal), true), { transport, legacy: "serve", maxSubscriptions: 8,
      onerror: () => console.error("MCP bridge request failed") });
    let closed = false;
    const close = async () => { if (closed) return; closed = true; await handle.close().catch(() => {}); await connected.close().catch(() => {}); };
    process.stdin.once("end", () => { void close(); }); process.once("SIGTERM", () => { void close(); }); process.once("SIGINT", () => { void close(); });
  } catch { await client?.close().catch(() => {}); console.error("Self-Kernel bridge could not validate its local server connection"); process.exitCode = 1; }
}
