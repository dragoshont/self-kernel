#!/usr/bin/env node
import { dirname, join, resolve } from "node:path";
import { lstat, readFile } from "node:fs/promises";
import { loopbackEndpoint, readConnectionFile } from "./client.js";
const argument = (name: string) => { const index = process.argv.indexOf(name); return index < 0 ? undefined : process.argv[index + 1]; };
const connectionFile = resolve(argument("--connection") ?? ".self-kernel-server/connection.json"), reviewerId = argument("--reviewer");
if (!reviewerId || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(reviewerId)) throw new Error("Usage: node admin-cli.js --connection connection.json --reviewer <reviewer ID>");
const connection = await readConnectionFile(connectionFile), endpoint = loopbackEndpoint(connection.endpoint);
const tokenPath = join(dirname(connectionFile), "admin.token"), stat = await lstat(tokenPath);
if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0) throw new Error("Admin credential must be a private regular file");
const token = (await readFile(tokenPath, "utf8")).trim(); if (!/^[A-Za-z0-9_-]{32,128}$/u.test(token)) throw new Error("Invalid admin credential format");
const response = await fetch(new URL("/admin/revoke", endpoint), { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
  body: JSON.stringify({ reviewerId }), redirect: "error", signal: AbortSignal.timeout(15_000) });
if (!response.ok) throw new Error(`Admin operation refused (${response.status})`);
console.log(JSON.stringify(await response.json(), null, 2));
