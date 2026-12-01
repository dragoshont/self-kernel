import { readFileSync, writeSync } from "node:fs";
import { type SignedReviewResult } from "@self/contracts";
import { IndependentPublisher } from "./host.js";
import { FIXTURE_POLICY, FIXTURE_WORKER } from "./fixtures.js";
import { unchangedReviewPolicy } from "./review-policy.js";
import { PinnedEs256Verifier, type PublicReviewerPin } from "./verifier.js";

// Test-only subprocess: all inputs are public fixture pins/results, never keys.
const [mode, directory] = process.argv.slice(2);
if (!directory || !["pending-kill", "commit-kill", "post-commit-kill", "replay"].includes(mode ?? "")) throw new Error("invalid crash-worker invocation");
const pin = JSON.parse(readFileSync(`${directory}/pin.json`, "utf8")) as PublicReviewerPin;
const verifier = new PinnedEs256Verifier();
const reviewer = verifier.pair(pin);
const host = await IndependentPublisher.open({
  databasePath: `${directory}/publisher.db`, runId: "crash-fixture", milestoneId: "release", worker: FIXTURE_WORKER,
  policy: unchangedReviewPolicy(FIXTURE_POLICY), allowArtifactRead: true, reviewer, verifier,
  dispatch: async (task) => ({ taskId: task.taskId, accepted: true, reviewer: { kernelId: reviewer.kernelId, spiffeId: reviewer.spiffeId, role: "reviewer" } }),
});
if (mode === "pending-kill") {
  await host.propose([{ path: "release.txt", bytes: Buffer.from("frozen release, not workspace bytes\n") }]);
  writeSync(1, `${JSON.stringify({ checkpoint: "pending-before-SIGKILL", status: host.status() })}\n`);
  process.kill(process.pid, "SIGKILL");
} else if (mode === "commit-kill") {
  const signed = JSON.parse(readFileSync(`${directory}/signed.json`, "utf8")) as SignedReviewResult;
  await host.submitReview(signed);
  await host.publish(host.status().milestone, () => {
    // All publication/commit/consumption writes happened but COMMIT did not.
    writeSync(1, `${JSON.stringify({ checkpoint: "inside-uncommitted-transaction", visibleToWriter: host.counts() })}\n`);
    process.kill(process.pid, "SIGKILL");
  });
} else if (mode === "post-commit-kill") {
  const before = host.status();
  const receipt = await host.publish(before.milestone);
  // This is a crash-checkpoint log, not the operation's normal reply.
  writeSync(1, `${JSON.stringify({ checkpoint: "after-COMMIT-before-normal-reply", before, after: host.status(), appliedNew: !receipt.alreadyApplied, applicationReplyEmitted: false })}\n`);
  process.kill(process.pid, "SIGKILL");
} else {
  const before = host.status();
  const receipt = await host.publish(before.milestone);
  writeSync(1, `${JSON.stringify({ checkpoint: "after-reopen-publication", before, receipt, after: host.status(), publications: host.publications() })}\n`);
  await host.close();
}
