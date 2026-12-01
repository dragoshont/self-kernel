#!/usr/bin/env node
/**
 * Experiment B3 — effect sink on the reviewer machine.
 *
 * A tiny HTTP endpoint that accepts idempotency-keyed effects from the worker
 * machine (through an SSH reverse tunnel). Duplicate deliveries are counted and
 * answered, never applied twice: the sink ledger is the external observation
 * point for exactly-once effect claims.
 *
 * Usage: npx tsx scripts/b3-sink.ts --port 18080 --ledger <file>
 */
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

const args = process.argv.slice(2);
function flag(name: string): string | undefined {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
}

const port = Number(flag("--port") ?? "18080");
const ledger = resolve(
  flag("--ledger") ?? process.env["B3_SINK_LEDGER"] ?? join(homedir(), ".self-kernel-b3/sink-ledger.jsonl"),
);
const ledgerSha256 = createHash("sha256").update(ledger).digest("hex");
if (!Number.isInteger(port) || port <= 0) throw new Error("--port must be a positive integer");
mkdirSync(dirname(ledger), { recursive: true });
try {
  writeFileSync(ledger, "", { flag: "wx" });
} catch {
  /* keep an existing ledger for restart recovery */
}

const seen = new Set<string>();
for (const line of readFileSync(ledger, "utf8").split("\n")) {
  if (!line.trim()) continue;
  try {
    const entry = JSON.parse(line) as { key?: unknown };
    if (typeof entry.key === "string") seen.add(entry.key);
  } catch {
    /* ignore a torn trailing line from a previous crash */
  }
}

const server = createServer((request, response) => {
  if (request.method === "GET" && request.url === "/health") {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ ok: true, distinct: seen.size, ledgerSha256 }));
    return;
  }
  if (request.method !== "POST" || request.url !== "/effect") {
    response.writeHead(404).end();
    return;
  }
  let body = "";
  request.setEncoding("utf8");
  request.on("data", (chunk: string) => {
    body += chunk;
    if (body.length > 64 * 1024) request.destroy();
  });
  request.on("end", () => {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(body) as Record<string, unknown>;
    } catch {
      response.writeHead(400, { "content-type": "application/json" });
      response.end(JSON.stringify({ error: "invalid-json" }));
      return;
    }
    const key = parsed["key"];
    if (typeof key !== "string" || key.length === 0) {
      response.writeHead(400, { "content-type": "application/json" });
      response.end(JSON.stringify({ error: "missing-key" }));
      return;
    }
    if (seen.has(key)) {
      appendFileSync(
        ledger,
        `${JSON.stringify({
          key,
          runId: parsed["runId"] ?? null,
          milestoneId: parsed["milestoneId"] ?? null,
          duplicate: true,
          receivedAt: new Date().toISOString(),
        })}\n`,
      );
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ duplicate: true, key }));
      return;
    }
    seen.add(key);
    appendFileSync(
      ledger,
      `${JSON.stringify({
        key,
        runId: parsed["runId"] ?? null,
        milestoneId: parsed["milestoneId"] ?? null,
        appliedAt: parsed["appliedAt"] ?? null,
        receivedAt: new Date().toISOString(),
      })}\n`,
    );
    response.writeHead(201, { "content-type": "application/json" });
    response.end(JSON.stringify({ duplicate: false, key }));
  });
});

server.listen(port, "127.0.0.1", () => {
  process.stdout.write(`READY ${port} ${ledger}\n`);
});

for (const signal of ["SIGTERM", "SIGINT"] as const) {
  process.on(signal, () => {
    server.close();
    process.exit(0);
  });
}
