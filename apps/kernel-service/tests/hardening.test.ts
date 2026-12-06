import { describe, expect, it } from "vitest";
import { chmod, lstat, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { KernelService } from "../src/service.js";
import { ephemeralReviewer } from "../../../scripts/independent-host/fixtures.js";
import type { ReviewTaskRequest } from "@self/contracts";
const parent = join(tmpdir(), "opencode");
async function fresh() { await mkdir(parent, { recursive: true }); return mkdtemp(join(parent, "server-hardening-test-")); }
async function cleanup(directory: string) {
  expect(directory.startsWith(join(parent, "server-hardening-test-"))).toBe(true);
  const relax = async (path: string): Promise<void> => { const stat = await lstat(path); if (stat.isSymbolicLink()) return;
    if (stat.isDirectory()) { await chmod(path, 0o700); for (const name of await readdir(path)) await relax(join(path, name)); } else if (stat.isFile()) await chmod(path, 0o600); };
  await relax(directory); await rm(directory, { recursive: true, force: true });
}
function counts(state: string, runId: string) { const db = new DatabaseSync(join(state, "runs", runId, "kernel.db"), { readOnly: true });
  try { return { transitions: Number(db.prepare("SELECT COUNT(*) AS n FROM transitions WHERE run_id=?").get(runId)!.n),
    consumed: Number(db.prepare("SELECT COUNT(*) AS n FROM approvals WHERE run_id=? AND consumed_at IS NOT NULL").get(runId)!.n) }; } finally { db.close(); } }

describe("review-driven authority and owned-state hardening", () => {
  it("never revives a cold old approval when a different active reviewer is configured", async () => {
    const directory = await fresh(), state = join(directory, "state"), a = ephemeralReviewer("reviewer-a"), b = ephemeralReviewer("reviewer-b");
    let service: KernelService | undefined;
    try {
      service = await KernelService.open({ stateDir: state, reviewerPin: a.pin });
      const run = await service.invoke("self_kernel_start_run", {}), runId = String(run.runId);
      const old = await service.invoke("self_kernel_prepare", { runId, files: [{ path: "test-trace.txt", content: "authority fixture PASS\n" }] });
      await service.invoke("self_kernel_submit_review", { runId, review: a.sign(a.payload(old.task as ReviewTaskRequest)) });
      await service.close(); service = await KernelService.open({ stateDir: state });
      await service.revokeReviewer(a.identity.kernelId); // Old run is cold; no resident kernel to revoke.
      await service.close(); service = await KernelService.open({ stateDir: state, reviewerPin: b.pin });
      let refusal = false; try { await service.invoke("self_kernel_commit", { runId, snapshotDigest: old.snapshotDigest, attempt: old.attempt }); } catch { refusal = true; }
      expect(counts(state, runId)).toEqual({ transitions: 0, consumed: 0 }); expect(refusal).toBe(true);
      const current = await service.invoke("self_kernel_prepare", { runId, files: [{ path: "test-trace.txt", content: "new authority fixture PASS\n" }] });
      await service.invoke("self_kernel_submit_review", { runId, review: b.sign(b.payload(current.task as ReviewTaskRequest)) });
      expect((await service.invoke("self_kernel_commit", { runId, snapshotDigest: current.snapshotDigest, attempt: current.attempt })).advanced).toBe(true);
      expect(counts(state, runId)).toEqual({ transitions: 1, consumed: 1 });
    } finally { await service?.close(); await cleanup(directory); }
  });
  it("does not adopt unmarked user state just because a filename resembles a service file", async () => {
    const directory = await fresh(), state = join(directory, "state");
    try { await mkdir(state); await writeFile(join(state, "worker.token"), "a".repeat(64));
      let service: KernelService | undefined; let refused = false; try { service = await KernelService.open({ stateDir: state }); } catch { refused = true; } finally { await service?.close(); }
      expect(refused).toBe(true); expect(await readFile(join(state, "worker.token"), "utf8")).toBe("a".repeat(64));
    } finally { await cleanup(directory); }
  });
  it("rejects a service database symlink without writing to its target", async () => {
    const directory = await fresh(), state = join(directory, "state");
    try { const first = await KernelService.open({ stateDir: state }); await first.close(); await rm(join(state, "service.db"));
      const target = join(directory, "user.db"), user = new DatabaseSync(target); user.exec("CREATE TABLE user_table(value TEXT); INSERT INTO user_table VALUES ('do not overwrite');"); user.close();
      await symlink(target, join(state, "service.db"));
      let service: KernelService | undefined, refused = false; try { service = await KernelService.open({ stateDir: state }); } catch { refused = true; } finally { await service?.close(); }
      expect(refused).toBe(true); const check = new DatabaseSync(target, { readOnly: true });
      try { expect(check.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row => row.name)).toEqual(["user_table"]); } finally { check.close(); }
    } finally { await cleanup(directory); }
  });
  it("does not remove a replacement lock it did not create", async () => {
    const directory = await fresh(), state = join(directory, "state");
    try { const service = await KernelService.open({ stateDir: state }); const replacement = JSON.stringify({ pid: process.pid, lease: "replacement-owner" });
      await writeFile(join(state, "server.lock"), replacement); await service.close();
      expect(await readFile(join(state, "server.lock"), "utf8")).toBe(replacement);
    } finally { await cleanup(directory); }
  });
  it("refuses worker/admin credentials accidentally configured to the same value", async () => {
    const directory = await fresh(), state = join(directory, "state");
    try { const first = await KernelService.open({ stateDir: state }); const token = await readFile(first.workerTokenFile); await first.close(); await writeFile(join(state, "admin.token"), token);
      await expect(KernelService.open({ stateDir: state })).rejects.toThrow();
    } finally { await cleanup(directory); }
  });
  it("refuses unsigned extra review fields and expired authority without recording an approval", async () => {
    const directory = await fresh(), state = join(directory, "state"), reviewer = ephemeralReviewer("reviewer");
    const service = await KernelService.open({ stateDir: state, reviewerPin: reviewer.pin });
    try {
      const runId = String((await service.invoke("self_kernel_start_run", {})).runId);
      const proposal = await service.invoke("self_kernel_prepare", { runId, files: [{ path: "test-trace.txt", content: "control PASS\n" }] });
      const task = proposal.task as ReviewTaskRequest, valid = reviewer.sign(reviewer.payload(task));
      await expect(service.invoke("self_kernel_submit_review", { runId, review: { ...valid, privateKey: "must not be collected" } })).rejects.toThrow();
      await expect(service.invoke("self_kernel_submit_review", { runId, review: { ...valid, signature: { ...valid.signature, extra: "untrusted" } } })).rejects.toThrow();
      const expired = reviewer.sign(reviewer.payload(task, { issuedAt: new Date(Date.now() - 2000).toISOString(), expiresAt: new Date(Date.now() - 1000).toISOString() }));
      await expect(service.invoke("self_kernel_submit_review", { runId, review: expired })).rejects.toThrow();
      expect(counts(state, runId)).toEqual({ transitions: 0, consumed: 0 });
    } finally { await service.close(); await cleanup(directory); }
  });
});
