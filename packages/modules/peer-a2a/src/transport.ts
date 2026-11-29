import { createHash, X509Certificate } from "node:crypto";
import { PEER_REVIEW_PROTOCOL } from "@self/contracts";
import { createServer, request, type Server } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { isIP, type AddressInfo } from "node:net";
import type { TLSSocket } from "node:tls";
import type { KernelIdentity } from "./identity.js";
import { parseSpiffeId } from "./identity.js";

export interface AuthenticatedPeer {
  fingerprint: string;
  spiffeId: string;
  certPem: string;
}

export type PeerAuthorizer = (
  peer: AuthenticatedPeer,
) => { ok: true; peerId: string; roles: string[] } | { ok: false; reason: string };

export interface HttpsServerOptions {
  identity: KernelIdentity;
  /** Pinned peer certificates; this is the mTLS trust bundle, not discovery. */
  trustedCertPems: string[];
  authorize: PeerAuthorizer;
  handler: (
    req: IncomingMessage,
    res: ServerResponse,
    peer: AuthenticatedPeer & { peerId: string; roles: string[] },
  ) => Promise<void>;
  maxBodyBytes?: number;
  maxConcurrentRequests?: number;
  minVersion?: "TLSv1.2" | "TLSv1.3";
  /** Defaults to loopback. Set explicitly for a physical two-machine experiment. */
  listenHost?: string;
  listenPort?: number;
}

export interface RunningServer {
  server: Server;
  port: number;
  /**
   * Swap the pinned peer trust bundle for future handshakes. Pairing or
   * revocation only changes transport authority after this is called.
   */
  reloadTrust(trustedCertPems: string[]): void;
  close(): Promise<void>;
}

export async function startHttpsServer(
  options: HttpsServerOptions,
): Promise<RunningServer> {
  const tlsOptions = () => ({
    key: options.identity.keyPem,
    cert: options.identity.certPem,
    ca: options.trustedCertPems,
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: options.minVersion ?? "TLSv1.3",
    maxVersion: "TLSv1.3" as const,
  });
  const server = createServer(tlsOptions(), (req, res) => {
    void handle(req, res);
  });

  const route = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.headers["x-self-peer-protocol"] !== PEER_REVIEW_PROTOCOL) {
      sendJson(res, 426, { error: `peer protocol required: ${PEER_REVIEW_PROTOCOL}` });
      return;
    }
    const socket = req.socket as TLSSocket;
    const cert = socket.getPeerX509Certificate();
    if (!cert) {
      sendJson(res, 401, { error: "client certificate required" });
      return;
    }
    const certPem = cert.toString();
    const fingerprint = createHash("sha256").update(cert.raw).digest("hex");
    const spiffeId = parseSpiffeId(certPem);
    if (!spiffeId) {
      sendJson(res, 401, { error: "client certificate has no SPIFFE identity" });
      return;
    }
    const decision = options.authorize({ fingerprint, spiffeId, certPem });
    if (!decision.ok) {
      sendJson(res, 403, { error: decision.reason });
      return;
    }
    try {
      await options.handler(req, res, {
        fingerprint,
        spiffeId,
        certPem,
        peerId: decision.peerId,
        roles: decision.roles,
      });
    } catch (error) {
      if (!res.headersSent) {
        sendJson(res, 500, {
          error: error instanceof Error ? error.message : String(error),
        });
      } else {
        res.end();
      }
    }
  };

  const maxConcurrentRequests = options.maxConcurrentRequests ?? 8;
  if (!Number.isInteger(maxConcurrentRequests) || maxConcurrentRequests < 1) {
    throw new RangeError("maxConcurrentRequests must be an integer >= 1");
  }
  let activeRequests = 0;
  const handle = async (
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> => {
    if (activeRequests >= maxConcurrentRequests) {
      res.setHeader("retry-after", "1");
      sendJson(res, 429, { error: "peer request concurrency budget exceeded" });
      return;
    }
    activeRequests += 1;
    try {
      await route(req, res);
    } finally {
      activeRequests -= 1;
    }
  };

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.listenPort ?? 0, options.listenHost ?? "127.0.0.1", () =>
      resolve(),
    );
  });
  const port = (server.address() as AddressInfo).port;

  return {
    server,
    port,
    reloadTrust: (trustedCertPems: string[]) => {
      server.setSecureContext({ ...tlsOptions(), ca: trustedCertPems });
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

export interface PeerRequestOptions {
  identity: KernelIdentity;
  /** The pinned peer certificate used as the only trust anchor. */
  peerCertPem: string;
  /** Expected peer certificate fingerprint. */
  peerFingerprint: string;
  url: string;
  method?: "GET" | "POST";
  body?: unknown;
  timeoutMs?: number;
  maxResponseBytes?: number;
  maxRequestBytes?: number;
  /** Override SNI/name verification only when the pinned certificate declares it. */
  serverName?: string;
  signal?: AbortSignal;
}

export interface PeerResponse {
  status: number;
  json: unknown;
  bytes: number;
}

export async function peerRequest(
  options: PeerRequestOptions,
): Promise<PeerResponse> {
  const response = await performRequest(options);
  let json: unknown = undefined;
  if (response.body.length > 0) {
    try {
      json = JSON.parse(response.body.toString("utf8"));
    } catch {
      throw new Error("peer returned malformed JSON");
    }
  }
  return { status: response.status, json, bytes: response.body.length };
}

export async function peerRequestBytes(
  options: PeerRequestOptions,
): Promise<{ status: number; body: Buffer }> {
  return performRequest(options);
}

async function performRequest(
  options: PeerRequestOptions,
): Promise<{ status: number; body: Buffer }> {
  const url = new URL(options.url);
  if (url.protocol !== "https:") {
    throw new Error("peer transport requires https");
  }
  const payload =
    options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body), "utf8");
  const maxResponse = options.maxResponseBytes ?? 2 * 1024 * 1024;
  if (payload && payload.byteLength > (options.maxRequestBytes ?? 256 * 1024)) {
    throw new Error("peer request exceeds size limit");
  }
  const endpointHost = url.hostname.replace(/^\[(.*)\]$/, "$1");
  const serverName =
    options.serverName ?? (isIP(endpointHost) ? undefined : endpointHost);

  return new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
    const req = request(
      {
        host: endpointHost,
        port: url.port || 443,
        path: `${url.pathname}${url.search}`,
        method: options.method ?? "GET",
        key: options.identity.keyPem,
        cert: options.identity.certPem,
        ca: [options.peerCertPem],
        // Let Node verify a literal IP SAN directly; use SNI/hostname checks for
        // DNS endpoints. The certificate fingerprint is checked separately.
        ...(serverName ? { servername: serverName } : {}),
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        // Never reuse a pooled socket: each call must re-authenticate against the
        // current pinned trust bundle so revocation takes effect immediately.
        agent: false,
        headers: {
          "x-self-peer-protocol": PEER_REVIEW_PROTOCOL,
          ...(payload === undefined
            ? {}
            : {
                "content-type": "application/json",
                "content-length": String(payload.length),
              }),
        },
      },
      (res) => {
        if (res.headers["x-self-peer-protocol"] !== PEER_REVIEW_PROTOCOL) {
          reject(new Error("peer did not return the required review protocol"));
          res.resume();
          return;
        }
        const socket = res.socket as TLSSocket;
        const cert = socket.getPeerX509Certificate();
        if (!cert) {
          reject(new Error("peer presented no certificate"));
          res.resume();
          return;
        }
        const fingerprint = createHash("sha256").update(cert.raw).digest("hex");
        if (fingerprint !== options.peerFingerprint) {
          reject(new Error("peer certificate fingerprint mismatch"));
          res.resume();
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > maxResponse) {
            reject(new Error("peer response exceeds size limit"));
            res.destroy();
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) });
        });
      },
    );
    req.setTimeout(options.timeoutMs ?? 10_000, () => {
      req.destroy(new Error("peer request timed out"));
    });
    const onAbort = (): void => {
      req.destroy(
        options.signal?.reason instanceof Error
          ? options.signal.reason
          : new Error("peer request cancelled"),
      );
    };
    req.once("close", () => options.signal?.removeEventListener("abort", onAbort));
    if (options.signal?.aborted) onAbort();
    else options.signal?.addEventListener("abort", onAbort, { once: true });
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

export async function readJsonBody(
  req: IncomingMessage,
  maxBytes = 256 * 1024,
): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buffer = chunk as Buffer;
    total += buffer.length;
    if (total > maxBytes) {
      throw new Error(`request body exceeds ${maxBytes} bytes`);
    }
    chunks.push(buffer);
  }
  if (total === 0) return undefined;
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

export function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
): void {
  const encoded = Buffer.from(JSON.stringify(body), "utf8");
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": String(encoded.length),
    "cache-control": "no-store",
    "x-self-peer-protocol": PEER_REVIEW_PROTOCOL,
  });
  res.end(encoded);
}

export function sendBytes(
  res: ServerResponse,
  status: number,
  body: Uint8Array,
  contentType = "application/octet-stream",
): void {
  res.writeHead(status, {
    "content-type": contentType,
    "content-length": String(body.byteLength),
    "cache-control": "no-store",
    "x-self-peer-protocol": PEER_REVIEW_PROTOCOL,
  });
  res.end(Buffer.from(body));
}

export function peerCertificateFingerprint(cert: X509Certificate): string {
  return createHash("sha256").update(cert.raw).digest("hex");
}
