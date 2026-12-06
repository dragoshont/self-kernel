import { describe, expect, it } from "vitest";
import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes, randomUUID } from "node:crypto";
import { loopbackEndpoint, readConnection, readConnectionFile } from "../src/client.js";
import { SERVICE_PROTOCOL } from "../src/protocol.js";

describe("local client credential/endpoint boundary", () => {
  it("refuses remote, DNS, HTTPS, userinfo, query and non-MCP credential egress", () => {
    for (const value of ["https://127.0.0.1:3900/mcp", "http://[::1]:3900/mcp", "http://example.invalid/mcp", "http://localhost:3900/mcp", "http://x@127.0.0.1:3900/mcp", "http://127.0.0.1:3900/mcp?next=remote", "http://127.0.0.1:3900/admin/revoke", "file:///fixture"]) expect(() => loopbackEndpoint(value)).toThrow();
    expect(loopbackEndpoint("http://127.0.0.1:3900/mcp").hostname).toBe("127.0.0.1");
  });
  it("reads only a private regular connection and its fixed worker token sibling", async () => {
    const parent = join(tmpdir(), "opencode"); await mkdir(parent, { recursive: true });
    const directory = await mkdtemp(join(parent, "server-client-test-"));
    try {
      const file = join(directory, "connection.json"), token = randomBytes(32).toString("base64url");
      const connection = { serviceProtocol: SERVICE_PROTOCOL, serverId: randomUUID(), endpoint: "http://127.0.0.1:3900/mcp", workerTokenFile: "worker.token" };
      await writeFile(file, JSON.stringify(connection), { mode: 0o600 }); await writeFile(join(directory, "worker.token"), token, { mode: 0o600 });
      expect((await readConnection(file)).token).toBe(token);
      await chmod(file, 0o644); await expect(readConnection(file)).rejects.toThrow(); await chmod(file, 0o600);
      await symlink(file, join(directory, "linked.json")); await expect(readConnection(join(directory, "linked.json"))).rejects.toThrow();
      await writeFile(file, JSON.stringify({ ...connection, workerTokenFile: "../other-token" })); await expect(readConnection(file)).rejects.toThrow();
    } finally { await rm(directory, { recursive: true, force: true }); }
  });
  it("validates admin connection identity and privacy without requiring a worker credential", async () => {
    const parent = join(tmpdir(), "opencode"); await mkdir(parent, { recursive: true });
    const directory = await mkdtemp(join(parent, "server-admin-connection-test-"));
    try {
      const file = join(directory, "connection.json");
      const connection = { serviceProtocol: SERVICE_PROTOCOL, serverId: randomUUID(), endpoint: "http://127.0.0.1:3900/mcp", workerTokenFile: "worker.token" };
      await writeFile(file, JSON.stringify(connection), { mode: 0o600 });
      expect(await readConnectionFile(file)).toEqual(connection);
      await expect(readConnection(file)).rejects.toThrow(); // Admin need not read or send the worker token.
      for (const invalid of [{ ...connection, serviceProtocol: "unknown" }, { ...connection, serverId: "untrusted" },
        { ...connection, endpoint: "http://[::1]:3900/mcp" }, { ...connection, endpoint: "http://example.invalid/mcp" },
        { ...connection, privateKey: "unsolicited" }]) {
        await writeFile(file, JSON.stringify(invalid)); await expect(readConnectionFile(file)).rejects.toThrow();
      }
      await writeFile(file, JSON.stringify(connection)); await chmod(file, 0o644); await expect(readConnectionFile(file)).rejects.toThrow();
      await chmod(file, 0o600); await symlink(file, join(directory, "linked.json")); await expect(readConnectionFile(join(directory, "linked.json"))).rejects.toThrow();
    } finally { await rm(directory, { recursive: true, force: true }); }
  });
});
