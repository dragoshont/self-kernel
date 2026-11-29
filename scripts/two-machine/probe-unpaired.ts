#!/usr/bin/env node

import { readFile } from "node:fs/promises";
import { request } from "node:https";
import { join } from "node:path";

const args = new Map<string, string>();
for (let index = 2; index < process.argv.length; index += 2) {
  const name = process.argv[index];
  const value = process.argv[index + 1];
  if (!name?.startsWith("--") || value === undefined) {
    throw new Error("usage: probe-unpaired.ts --identity-dir DIR --server-cert FILE --url URL");
  }
  args.set(name.slice(2), value);
}

const identityDir = args.get("identity-dir");
const serverCert = args.get("server-cert");
const rawUrl = args.get("url");
if (!identityDir || !serverCert || !rawUrl) {
  throw new Error("identity-dir, server-cert and url are required");
}
const [key, cert, ca] = await Promise.all([
  readFile(join(identityDir, "key.pem"), "utf8"),
  readFile(join(identityDir, "cert.pem"), "utf8"),
  readFile(serverCert, "utf8"),
]);
const url = new URL(rawUrl);

let status: number | undefined;
try {
  status = await new Promise<number>((resolve, reject) => {
    const req = request(
      {
        host: url.hostname,
        port: url.port,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        key,
        cert,
        ca: [ca],
        rejectUnauthorized: true,
        agent: false,
        headers: { "x-self-peer-protocol": "self.peer-review.v1" },
      },
      (response) => {
        response.resume();
        response.on("end", () => resolve(response.statusCode ?? 0));
      },
    );
    req.on("error", reject);
    req.end();
  });
} catch (error) {
  console.log(
    JSON.stringify(
      {
        rejected: true,
        error: error instanceof Error ? error.message : String(error),
        url: rawUrl,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

if (status !== undefined) {
  throw new Error(`unpaired client unexpectedly received HTTP ${status}`);
}
throw new Error("probe ended without either a transport error or a response");
