import { McpServer, type ServerContext } from "@modelcontextprotocol/server";
import { SERVICE_NAME, SERVICE_VERSION, TOOL_DESCRIPTIONS, TOOL_NAMES, ToolInputs, type ToolName } from "./protocol.js";

export type ToolDispatch = (name: ToolName, args: unknown, signal?: AbortSignal) => Promise<Record<string, unknown>>;
export function publicError(error: unknown): { code: string; message: string } {
  const code = error && typeof error === "object" && "code" in error && typeof error.code === "string" ? error.code : "REQUEST_FAILED";
  const raw = error instanceof Error ? error.message : "Request failed";
  const message = raw.replace(/\/(?:Users|home)\/[^\s"'<>]+/gu, "<private-path>")
    .replace(/\/(?:private\/)?var\/folders\/[^\s"'<>]+/gu, "<temporary-path>");
  return { code, message: message.slice(0, 500) };
}
export function makeMcpServer(dispatch: ToolDispatch, bridge = false): McpServer {
  const server = new McpServer({ name: bridge ? "self-kernel-opencode" : SERVICE_NAME, version: SERVICE_VERSION }, { capabilities: { tools: {} } });
  for (const name of TOOL_NAMES) {
    server.registerTool(name, {
      description: TOOL_DESCRIPTIONS[name], inputSchema: ToolInputs[name],
      annotations: { readOnlyHint: name === "self_kernel_handshake" || name === "self_kernel_status",
        destructiveHint: name === "self_kernel_cancel", idempotentHint: ["self_kernel_handshake", "self_kernel_status", "self_kernel_commit"].includes(name), openWorldHint: false },
    }, async (args: unknown, ctx: ServerContext) => {
      try { const output = await dispatch(name, args, ctx.mcpReq.signal); return { content: [{ type: "text" as const, text: JSON.stringify(output) }], structuredContent: output }; }
      catch (error) { const output = { error: publicError(error) }; return { isError: true, content: [{ type: "text" as const, text: JSON.stringify(output) }], structuredContent: output }; }
    });
  }
  return server;
}
