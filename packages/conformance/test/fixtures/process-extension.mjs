import { createInterface } from "node:readline";

const readline = createInterface({ input: process.stdin });
let initialized = false;

function send(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

readline.on("line", (line) => {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    return;
  }
  if (request.method === "$/initialize") {
    initialized = true;
    send({
      jsonrpc: "2.0",
      id: request.id,
      result: {
        ok: true,
        value: {
          extensionId: "test.rpc-policy",
          manifestId: "test.rpc-policy",
          manifestVersion: "0.1.0",
          ready: true,
          provides: ["policy.evaluate.v1"],
        },
      },
    });
    return;
  }
  if (request.method === "$/shutdown") {
    send({ jsonrpc: "2.0", id: request.id, result: { ok: true, value: null } });
    setTimeout(() => process.exit(0), 5);
    return;
  }
  if (request.method === "$/cancelRequest") return;
  if (!initialized) return;
  if (process.env.SELF_RPC_MODE === "crash") process.exit(23);
  if (process.env.SELF_RPC_MODE === "timeout") return;
  if (process.env.SELF_RPC_MODE === "oversize") {
    send({
      jsonrpc: "2.0",
      id: request.id,
      result: { ok: true, value: "x".repeat(100_000) },
    });
    return;
  }
  send({
    jsonrpc: "2.0",
    id: request.id,
    result: { ok: true, value: { kind: "allow" } },
  });
});
