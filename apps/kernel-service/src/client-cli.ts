#!/usr/bin/env node
import { KernelClient } from "./client.js";
const index = process.argv.indexOf("--connection"), path = index >= 0 ? process.argv[index + 1] : ".self-kernel-server/connection.json";
if (!path) throw new Error("Connection file required");
const client = await KernelClient.fromConnection(path);
try { console.log(JSON.stringify({ handshake: client.handshake, negotiatedMcpVersion: client.mcp.getNegotiatedProtocolVersion(), tools: (await client.mcp.listTools()).tools.map(tool => tool.name), credentialValuesPrinted: false }, null, 2)); }
finally { await client.close(); }
