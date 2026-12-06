import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { lstat, readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { z } from "zod";
import { EXPECTED_KERNEL_API_VERSION, SERVICE_NAME, SERVICE_PROTOCOL, SERVICE_VERSION, SUPPORTED_PROFILES, ServiceError, TOOL_NAMES, ToolInputs, type ConnectionFile, type Handshake, type ToolName } from "./protocol.js";

const ConnectionSchema = z.strictObject({ serviceProtocol: z.literal(SERVICE_PROTOCOL), serverId: z.string().uuid(), endpoint: z.string().url(), workerTokenFile: z.literal("worker.token") });
const HandshakeSchema = z.strictObject({ serviceProtocol: z.literal(SERVICE_PROTOCOL), serverId: z.string().uuid(), instanceId: z.string().uuid(), nonce: z.string(),
  kernelApiVersion: z.literal(EXPECTED_KERNEL_API_VERSION), profiles: z.array(z.string()), tools: z.array(z.enum(TOOL_NAMES as [ToolName, ...ToolName[]])), reviewerConfigured: z.boolean(),
  effectBoundary: z.literal("milestone.advance"), trustClass: z.literal("trusted-native") });
export function loopbackEndpoint(value: string): URL {
  const url = new URL(value);
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || url.username || url.password || url.hash || url.search || url.pathname !== "/mcp") {
    throw new ServiceError("UNSAFE_ENDPOINT", "Only the literal IPv4 loopback HTTP /mcp endpoint served by this implementation is supported");
  }
  return url;
}
async function privateFile(path: string): Promise<string> {
  const stat = await lstat(path);
  if (!stat.isFile() || stat.isSymbolicLink() || process.platform !== "win32" && (stat.mode & 0o077) !== 0) throw new ServiceError("UNSAFE_CREDENTIAL_FILE", "Credential files must be private regular files");
  return readFile(path, "utf8");
}
export async function readConnectionFile(path: string): Promise<ConnectionFile> {
  const connection = ConnectionSchema.parse(JSON.parse(await privateFile(resolve(path)))); loopbackEndpoint(connection.endpoint); return connection;
}
export async function readConnection(path: string): Promise<{ connection: ConnectionFile; token: string }> {
  const absolute = resolve(path); const connection = await readConnectionFile(absolute);
  const token = (await privateFile(join(dirname(absolute), connection.workerTokenFile))).trim();
  if (!/^[A-Za-z0-9_-]{32,128}$/u.test(token)) throw new ServiceError("INVALID_CREDENTIAL", "Invalid local credential format");
  return { connection, token };
}
export class KernelClient {
  readonly mcp: Client;
  private connected = false;
  handshake?: Handshake;
  private constructor(readonly endpoint: URL, private readonly expectedServerId: string, token: string, mode: "legacy" | "auto") {
    this.mcp = new Client({ name: "self-kernel-client", version: SERVICE_VERSION }, { capabilities: {}, versionNegotiation: mode === "auto" ? { mode: "auto" } : { mode: "legacy" } });
    this.transport = new StreamableHTTPClientTransport(endpoint, { authProvider: { token: async () => token }, requestInit: { redirect: "error" },
      onInsufficientScope: "throw", maxStepUpRetries: 0,
      fetch: async (input, init) => { const url = new URL(input instanceof Request ? input.url : input.toString());
        if (url.origin !== endpoint.origin || url.pathname !== endpoint.pathname) throw new ServiceError("UNSAFE_REQUEST", "Credential egress outside the configured local endpoint refused");
        return fetch(input, { ...init, redirect: "error" }); } });
  }
  private readonly transport: StreamableHTTPClientTransport;
  static async connect(options: { endpoint: string; token: string; expectedServerId: string; mode?: "legacy" | "auto"; requiredProfiles?: string[] }): Promise<KernelClient> {
    const url = loopbackEndpoint(options.endpoint);
    if (!/^[A-Za-z0-9_-]{32,128}$/u.test(options.token) || !z.string().uuid().safeParse(options.expectedServerId).success) throw new ServiceError("INVALID_CREDENTIAL", "Valid local credential and expected server identity required");
    const client = new KernelClient(url, options.expectedServerId, options.token, options.mode ?? "legacy");
    try {
      await client.mcp.connect(client.transport, { timeout: 10_000 }); client.connected = true;
      const info = client.mcp.getServerVersion(), version = client.mcp.getNegotiatedProtocolVersion();
      if (info?.name !== SERVICE_NAME || info.version !== SERVICE_VERSION || !version || !client.mcp.getServerCapabilities()?.tools) throw new ServiceError("INCOMPATIBLE_SERVER", "MCP server identity/capabilities incompatible");
      const nonce = randomBytes(16).toString("hex"), requiredProfiles = options.requiredProfiles ?? [...SUPPORTED_PROFILES];
      const response = HandshakeSchema.parse(await client.call("self_kernel_handshake", { serviceProtocol: SERVICE_PROTOCOL, nonce, requiredProfiles }));
      if (response.nonce !== nonce || response.serverId !== options.expectedServerId || requiredProfiles.some(profile => !response.profiles.includes(profile)) || TOOL_NAMES.some(name => !response.tools.includes(name))) {
        throw new ServiceError("HANDSHAKE_MISMATCH", "Service nonce, identity or capability agreement failed");
      }
      const tools = await client.mcp.listTools(); if (TOOL_NAMES.some(name => !tools.tools.some(tool => tool.name === name))) throw new ServiceError("MISSING_TOOL", "Advertised service tools unavailable");
      client.handshake = response; return client;
    } catch (error) { await client.close().catch(() => {}); throw error; }
  }
  static async fromConnection(path: string, options: { mode?: "legacy" | "auto" } = {}): Promise<KernelClient> {
    const { connection, token } = await readConnection(path); return this.connect({ endpoint: connection.endpoint, token, expectedServerId: connection.serverId, ...options });
  }
  async call(name: ToolName, args: unknown, signal?: AbortSignal): Promise<Record<string, unknown>> {
    if (!this.connected) throw new ServiceError("DISCONNECTED", "Client is not connected");
    const parsed = ToolInputs[name].safeParse(args); if (!parsed.success) throw new ServiceError("INVALID_ARGUMENTS", "Invalid tool arguments");
    const result = await this.mcp.callTool({ name, arguments: parsed.data }, { timeout: 15_000, ...(signal ? { signal } : {}) });
    let output: any = result.structuredContent;
    if (!output) { const item = result.content.find(item => item.type === "text"); output = item && item.type === "text" ? JSON.parse(item.text) : null; }
    if (!output || typeof output !== "object" || Array.isArray(output)) throw new ServiceError("INVALID_RESPONSE", "Structured service result required");
    if (result.isError || output.error) throw new ServiceError(typeof output.error?.code === "string" ? output.error.code : "REMOTE_ERROR", typeof output.error?.message === "string" ? output.error.message : "Service request failed");
    return output;
  }
  async close() { this.connected = false; await this.mcp.close(); }
}
