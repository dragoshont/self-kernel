import { describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { randomBytes, randomUUID } from "node:crypto";

const run = promisify(execFile);
async function fresh() {
  const parent = join(tmpdir(), "opencode"); await mkdir(parent, { recursive: true });
  return mkdtemp(join(parent, "server-cli-test-"));
}
async function cli(name: string, args: string[], cwd: string) {
  return run(process.execPath, ["--import", import.meta.resolve("tsx"), fileURLToPath(new URL(`../src/${name}.ts`, import.meta.url)), ...args],
    { cwd, timeout: 15_000, maxBuffer: 1024 * 1024, env: { ...process.env, TSX_DISABLE_CACHE: "1" } });
}

describe("operator CLI refusal before signing or admin egress", () => {
  it("signs only explicit exact-label nonzero evidence, and never overwrites a prior review", async () => {
    const directory = await fresh();
    try {
      await cli("reviewer-cli", ["init", "--out", "reviewer"], directory);
      const task = { taskId: `task_${randomUUID()}`, runId: randomUUID(), milestoneId: "release", snapshotDigest: "a".repeat(64),
        attempt: 1, evidence: ["snapshot-digest", "test-trace"], deadlineAt: new Date(Date.now() + 300_000).toISOString() };
      await writeFile(join(directory, "task.json"), JSON.stringify(task), { mode: 0o600 });
      const args = ["sign", "--key", "reviewer/private-key.pem", "--pin", "reviewer/public-pin.json", "--task", "task.json", "--verdict", "approve", "--out", "review.json"];
      await expect(cli("reviewer-cli", args, directory)).rejects.toThrow();
      const valid = [{ label: "snapshot-digest", digest: task.snapshotDigest }, { label: "test-trace", digest: "b".repeat(64) }];
      for (const evidence of [valid.slice(0, 1), [...valid, { label: "unsolicited", digest: "c".repeat(64) }],
        [valid[0], valid[0]], [valid[0], { label: "test-trace", digest: "0".repeat(64) }]]) {
        await writeFile(join(directory, "evidence.json"), JSON.stringify(evidence), { mode: 0o600 });
        await expect(cli("reviewer-cli", [...args, "--evidence", "evidence.json"], directory)).rejects.toThrow();
        await expect(readFile(join(directory, "review.json"))).rejects.toThrow();
      }
      await writeFile(join(directory, "evidence.json"), JSON.stringify(valid));
      const signed = await cli("reviewer-cli", [...args, "--evidence", "evidence.json"], directory);
      expect(JSON.parse(signed.stdout).signed).toBe(true);
      const original = await readFile(join(directory, "review.json"), "utf8"); expect(JSON.parse(original).payload.evidence).toEqual(valid);
      await expect(cli("reviewer-cli", [...args, "--evidence", "evidence.json"], directory)).rejects.toThrow();
      expect(await readFile(join(directory, "review.json"), "utf8")).toBe(original);
    } finally { await rm(directory, { recursive: true, force: true }); }
  });
  it("refuses a connection with an invalid protocol before the admin credential can be sent", async () => {
    const directory = await fresh();
    try {
      await writeFile(join(directory, "connection.json"), JSON.stringify({ serviceProtocol: "unknown", serverId: randomUUID(),
        endpoint: "http://127.0.0.1:1/mcp", workerTokenFile: "worker.token" }), { mode: 0o600 });
      await writeFile(join(directory, "admin.token"), randomBytes(32).toString("base64url"), { mode: 0o600 });
      const failure = await cli("admin-cli", ["--connection", "connection.json", "--reviewer", "reviewer"], directory).catch(error => error);
      expect(failure.code).not.toBe(0); expect(failure.stderr).toContain("serviceProtocol");
      expect(failure.stderr).not.toContain("fetch failed");
    } finally { await rm(directory, { recursive: true, force: true }); }
  });
});
