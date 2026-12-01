#!/usr/bin/env node
/**
 * Experiment A3 — local policy gateway for the INSTALLED OpenCode CLI.
 *
 * The installed CLI's git-loaded v2 plugin cannot import this repository, so
 * the plugin speaks newline-delimited JSON over a private Unix socket to this
 * gateway. The gateway holds the real kernel authority: it spawns the same
 * kernel policy worker the SDK experiment uses (`opencode-native-worker.ts`)
 * over NDJSON-RPC and drives it through the audited
 * `createNativePermissionBridge`, which is the only translation from an
 * OpenCode evaluate event to `policy.evaluate.v1`.
 *
 * Wire shape (one JSON object per line):
 *   request  {"id":string,"sessionID":string,"action":"shell","resources":[string]}
 *   response {"id":string,"kind":"allow"|"ask"|"deny","reason"?:string}
 *
 * The request `id` must be the caller's non-empty action identity (the OpenCode
 * evaluate event's `source.id`, i.e. the tool call id). The gateway never
 * invents one: a request without an identity is denied, and the bridge's ledger
 * row and the gateway reply row then share exactly that identity, which is what
 * lets the recorder correlate one tool call, one hook transaction and one
 * kernel decision without positional selection.
 *
 * Fail-closed: the bridge starts by setting effect=deny, so any transport
 * failure (worker exit, timeout, malformed reply) leaves the request denied.
 *
 * Usage: node --import tsx experiment-a3-gateway.ts <socket> <stateDir> <fault> <ledger>
 * fault: healthy | exit | timeout | malformed
 */
import { createServer, type Socket } from "node:net";
import { createHash } from "node:crypto";
import { mkdir, rm } from "node:fs/promises";
import { appendFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ChildProcessTransport } from "@self/kernel";
import {
  createNativePermissionBridge,
  type BridgeDecision,
} from "@self/module-opencode-adapter/native-bridge";

const [socketPathArg, stateDirArg, faultArg, ledgerPathArg] = process.argv.slice(2);
const fault = faultArg ?? "healthy";
if (
  !socketPathArg ||
  !stateDirArg ||
  !ledgerPathArg ||
  !["healthy", "exit", "timeout", "malformed"].includes(fault)
) {
  throw new Error("usage: <socket> <stateDir> <healthy|exit|timeout|malformed> <ledger>");
}
const socketPath: string = socketPathArg;
const stateDir: string = stateDirArg;
const ledgerPath: string = ledgerPathArg;

const scriptDir = dirname(fileURLToPath(import.meta.url));
const workerEntry = resolve(scriptDir, "opencode-native-worker.ts");
const extensionId = "org.self.opencode-bounded-adapter";
const runId = "native-fixture";
const worker: { kernelId: string; identity: string; roles: string[] } = {
  kernelId: "native-policy",
  identity: "native-tool-fixture",
  roles: ["worker"],
};

await mkdir(dirname(socketPath), { recursive: true });
await rm(socketPath, { force: true });

const transport = new ChildProcessTransport({
  command: [
    process.execPath,
    "--import",
    import.meta.resolve("tsx"),
    workerEntry,
    joinState(stateDir),
    fault,
  ],
  extensionId,
  maxRequestBytes: 64 * 1024,
  maxResponseBytes: 64 * 1024,
});
await transport.start({ extensionId, kernel: { kernelId: "native-policy" }, grants: [] });

const bridge = createNativePermissionBridge({
  transport,
  action: "shell",
  runId,
  worker,
  timeoutMs: 1_000,
  onDecision: (decision: BridgeDecision) => {
    appendFileSync(ledgerPath, `${JSON.stringify(decision)}\n`);
  },
});

interface PendingRequest {
  id: string;
  sessionID: string;
  resources: string[];
}

function joinState(dir: string): string {
  return resolve(dir, "kernel");
}

function parseLine(line: string): PendingRequest | null {
  try {
    const value = JSON.parse(line) as Record<string, unknown>;
    if (
      typeof value["id"] === "string" &&
      value["id"].length > 0 &&
      typeof value["sessionID"] === "string" &&
      value["action"] === "shell" &&
      Array.isArray(value["resources"]) &&
      value["resources"].every((entry) => typeof entry === "string")
    ) {
      return {
        id: value["id"],
        sessionID: value["sessionID"],
        resources: value["resources"] as string[],
      };
    }
  } catch {
    /* malformed request */
  }
  return null;
}

async function reply(connection: Socket, request: PendingRequest | null, raw: string): Promise<void> {
  const id = request?.id ?? "invalid";
  if (!request) {
    connection.write(`${JSON.stringify({ id, kind: "deny", reason: "malformed gateway request" })}\n`);
    return;
  }
  const event = {
    sessionID: request.sessionID,
    action: "shell",
    resources: request.resources,
    // The identity is forwarded verbatim from the caller's evaluate event
    // (`source.id`); the bridge correlates its ledger row on exactly this id.
    source: { type: "tool" as const, id: request.id },
    effect: "ask" as "allow" | "ask" | "deny",
    message: undefined as string | undefined,
  };
  const started = Date.now();
  try {
    try {
      await bridge(event);
    } catch {
      event.effect = "deny";
      event.message = "gateway failure";
    }
    // The gateway half of the action+hook transaction is recorded before the
    // reply is attempted and always carries the shared action identity, so a
    // broken pipe cannot erase the correlation evidence.
    appendFileSync(
      ledgerPath,
      `${JSON.stringify({
        event: "reply",
        actionId: request.id,
        sessionSha256: createHash("sha256").update(request.sessionID).digest("hex"),
        commandSha256: request.resources.length === 1 ? createHash("sha256").update(request.resources[0]!).digest("hex") : null,
        kind: event.effect === "deny" ? "deny" : event.effect === "allow" ? "allow" : "ask",
        durationMs: Date.now() - started,
      })}\n`,
    );
    connection.write(
      `${JSON.stringify({
        id: request.id,
        kind: event.effect,
        ...(event.message ? { reason: event.message } : {}),
      })}\n`,
    );
  } catch {
    /* client went away mid-reply; the decision stays in the ledger */
  }
}

const server = createServer((connection) => {
  connection.setEncoding("utf8");
  let buffer = "";
  let queue: Promise<void> = Promise.resolve();
  connection.on("data", (chunk: string) => {
    buffer += chunk;
    let index = buffer.indexOf("\n");
    while (index >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (line.length > 0) {
        const request = parseLine(line);
        queue = queue.then(() => reply(connection, request, line));
      }
      index = buffer.indexOf("\n");
    }
  });
  connection.on("error", () => {
    /* client went away; nothing to answer */
  });
});

server.listen(socketPath, () => {
  process.stdout.write(`READY ${process.pid}\n`);
});

async function shutdown(): Promise<void> {
  server.close();
  await transport.shutdown().catch(() => undefined);
  await rm(socketPath, { force: true });
  process.exit(0);
}

process.on("SIGTERM", () => void shutdown());
process.on("SIGINT", () => void shutdown());
