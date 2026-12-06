import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { once } from "node:events";
import { createMcpHandler } from "@modelcontextprotocol/server";
import { z } from "zod";
import { KernelService } from "./service.js";
import { makeMcpServer, publicError } from "./mcp.js";
import { MAX_BODY_BYTES, SERVICE_PROTOCOL, ServiceError, type PublicReviewerPin } from "./protocol.js";

const RevokeInput = z.strictObject({ reviewerId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u) });
export interface RunningServer { service: KernelService; endpoint: string; port: number; close(): Promise<void> }
async function body(request: IncomingMessage): Promise<Buffer> {
  const declared = request.headers["content-length"];
  if (declared !== undefined && (!/^\d+$/u.test(declared) || Number(declared) > MAX_BODY_BYTES)) throw new ServiceError("BODY_TOO_LARGE", "Request body exceeds limit");
  const chunks: Buffer[] = []; let length = 0;
  for await (const chunk of request) { const bytes = Buffer.from(chunk); length += bytes.length;
    if (length > MAX_BODY_BYTES) throw new ServiceError("BODY_TOO_LARGE", "Request body exceeds limit"); chunks.push(bytes); }
  return Buffer.concat(chunks);
}
async function respond(response: ServerResponse, web: Response) {
  response.writeHead(web.status, Object.fromEntries(web.headers));
  if (!web.body) { response.end(); return; }
  const reader = web.body.getReader();
  try { for (;;) { const item = await reader.read(); if (item.done || response.destroyed) break;
    if (!response.write(Buffer.from(item.value))) await once(response, "drain"); } }
  finally { if (response.destroyed) await reader.cancel().catch(() => {}); reader.releaseLock(); response.end(); }
}
const jsonResponse = (status: number, output: unknown) => new Response(JSON.stringify(output), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

export async function startServer(options: { stateDir: string; reviewerPin?: PublicReviewerPin; port?: number }): Promise<RunningServer> {
  const service = await KernelService.open({ stateDir: options.stateDir, ...(options.reviewerPin ? { reviewerPin: options.reviewerPin } : {}) });
  const mcp = createMcpHandler(() => makeMcpServer((name, args, signal) => service.invoke(name, args, signal)),
    { legacy: "stateless", responseMode: "json", maxRequestBodySize: MAX_BODY_BYTES, maxSubscriptions: 8 });
  let port = 0, closing: Promise<void> | undefined;
  const http = createServer({ maxHeaderSize: 16 * 1024 }, async (request, response) => {
    const abort = new AbortController(); request.once("aborted", () => abort.abort());
    response.once("close", () => { if (!response.writableEnded) abort.abort(); });
    try {
      const expectedHost = new URL(`http://127.0.0.1:${port}`).host;
      if (request.headers.host !== expectedHost) { request.resume(); await respond(response, jsonResponse(403, { error: { code: "INVALID_HOST", message: "Loopback host required" } })); return; }
      const origin = request.headers.origin;
      if (origin !== undefined && origin !== `http://${expectedHost}`) { request.resume(); await respond(response, jsonResponse(403, { error: { code: "INVALID_ORIGIN", message: "Cross-origin requests refused" } })); return; }
      const url = new URL(request.url ?? "/", `http://${expectedHost}`);
      if (request.method === "GET" && url.pathname === "/healthz") {
        request.resume(); await respond(response, jsonResponse(200, { status: "ready", serviceProtocol: SERVICE_PROTOCOL, serverId: service.serverId, instanceId: service.instanceId })); return;
      }
      const role = url.pathname === "/admin/revoke" ? "admin" : "worker";
      if (!["/mcp", "/admin/revoke"].includes(url.pathname)) { request.resume(); await respond(response, jsonResponse(404, { error: { code: "NOT_FOUND", message: "Route not found" } })); return; }
      if (!service.authorize(request.headers.authorization, role)) { request.resume(); await respond(response, jsonResponse(401, { error: { code: "UNAUTHORIZED", message: "Local service credential required" } })); return; }
      const data = request.method === "POST" ? await body(request) : undefined;
      if (url.pathname === "/admin/revoke") {
        if (request.method !== "POST") { await respond(response, jsonResponse(405, { error: { code: "METHOD_NOT_ALLOWED", message: "POST required" } })); return; }
        if (!request.headers["content-type"]?.toLowerCase().startsWith("application/json")) { await respond(response, jsonResponse(415, { error: { code: "CONTENT_TYPE", message: "JSON content type required" } })); return; }
        const input = RevokeInput.parse(JSON.parse(data!.toString("utf8"))); await respond(response, jsonResponse(200, await service.revokeReviewer(input.reviewerId))); return;
      }
      const headers = new Headers(); for (const [name, value] of Object.entries(request.headers)) {
        if (typeof value === "string") headers.set(name, value); else if (Array.isArray(value)) headers.set(name, value.join(", "));
      }
      const web = new Request(url, { method: request.method, headers, ...(data ? { body: new Uint8Array(data) } : {}), signal: abort.signal });
      await respond(response, await mcp.fetch(web));
    } catch (error) {
      if (response.headersSent || response.destroyed) { response.destroy(); return; }
      const known = error instanceof ServiceError || error instanceof z.ZodError || error instanceof SyntaxError;
      const result = jsonResponse(error instanceof ServiceError && error.code === "BODY_TOO_LARGE" ? 413 : known ? 400 : 500,
        { error: known ? publicError(error) : { code: "INTERNAL_ERROR", message: "Request failed" } });
      if (error instanceof ServiceError && error.code === "BODY_TOO_LARGE") result.headers.set("connection", "close");
      await respond(response, result);
    }
  });
  http.requestTimeout = 30_000; http.headersTimeout = 10_000;
  try { http.listen(options.port ?? 0, "127.0.0.1"); await once(http, "listening"); port = (http.address() as { port: number }).port; }
  catch (error) { await mcp.close(); await service.close(); throw error; }
  return { service, port, endpoint: `http://127.0.0.1:${port}/mcp`, close() {
    closing ??= (async () => { await mcp.close(); http.closeAllConnections(); await new Promise<void>((resolve, reject) => http.close(error => error ? reject(error) : resolve())); await service.close(); })();
    return closing;
  } };
}
