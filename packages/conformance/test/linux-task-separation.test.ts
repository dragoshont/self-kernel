import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { RemoteTaskStore } from "@self/module-peer-a2a";
import { Store } from "@self/kernel";

/**
 * C09-14 is intentionally platform-gated. Darwin skips it; the exact same
 * source is required to execute it on the native Linux host record.
 */
const linux = process.platform === "linux" ? describe : describe.skip;

linux("C09-14 concurrent reviewer/local task separation on Linux", () => {
  it("keeps a remote review task independent from a local task with overlapping IDs", async () => {
    const dir = await mkdtemp(join(tmpdir(), "self-linux-separation-"));
    const local = Store.open(join(dir, "local-kernel.db"));
    const remote = new RemoteTaskStore(join(dir, "reviewer-a2a.db"));
    const now = new Date().toISOString();
    const sharedRunId = "shared-run-id";
    const sharedMilestoneId = "shared-milestone-id";
    const sharedTaskId = "shared-task-id";

    try {
      await Promise.all([
        Promise.resolve().then(() =>
          local.createRun({
            runId: sharedRunId,
            status: "active",
            workerKernelId: "local-worker",
            workerIdentity: "local-worker",
            workerRoles: ["implementer"],
            createdAt: now,
            updatedAt: now,
            data: { localTask: sharedTaskId },
          }),
        ),
        Promise.resolve().then(() =>
          remote.create(
            {
              taskId: sharedTaskId,
              runId: sharedRunId,
              milestoneId: sharedMilestoneId,
              snapshotDigest: "a".repeat(64),
              attempt: 1,
              evidence: ["snapshot-digest"],
              requestedBy: {
                kernelId: "remote-worker",
                spiffeId: "spiffe://self.local/kernel/remote-worker",
              },
              deadlineAt: new Date(Date.now() + 60_000).toISOString(),
            },
            now,
          ),
        ),
      ]);

      local.upsertMilestone({
        runId: sharedRunId,
        milestoneId: sharedMilestoneId,
        state: "approved",
        snapshotDigest: "b".repeat(64),
        attempt: 7,
        updatedAt: now,
      });
      remote.setState(sharedTaskId, "reviewing", now);

      expect(local.getRun(sharedRunId)).toMatchObject({
        status: "active",
        workerKernelId: "local-worker",
      });
      expect(local.getMilestone(sharedRunId, sharedMilestoneId)).toMatchObject({
        state: "approved",
        attempt: 7,
        snapshotDigest: "b".repeat(64),
      });
      expect(remote.get(sharedTaskId)).toMatchObject({
        taskId: sharedTaskId,
        state: "reviewing",
        request: {
          runId: sharedRunId,
          milestoneId: sharedMilestoneId,
          attempt: 1,
          snapshotDigest: "a".repeat(64),
        },
      });

      remote.setState(sharedTaskId, "failed", now, "reviewer-local-evidence failure");
      expect(local.getRun(sharedRunId)?.status).toBe("active");
      expect(local.getMilestone(sharedRunId, sharedMilestoneId)?.state).toBe("approved");
      expect(remote.get(sharedTaskId)).toMatchObject({
        state: "failed",
        error: "reviewer-local-evidence failure",
      });
    } finally {
      remote.close();
      local.close();
    }
  });
});
