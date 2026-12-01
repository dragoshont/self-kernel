import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { canonicalJson, sha256Hex } from "@self/contracts";
import { type FixtureReviewer } from "./scenarios.js";

/** Execute real process deaths, not an in-memory close/reopen pretending to crash. */
export async function runCrashScenario(directory: string, reviewer: FixtureReviewer) {
  await mkdir(directory); // A fresh fixture subdirectory only; never overwrite inputs.
  await writeFile(`${directory}/pin.json`, JSON.stringify(reviewer.pin));
  const run = (mode: string) => {
    const result = spawnSync(process.execPath, ["--import", "tsx", "scripts/independent-host/crash-worker.ts", mode, directory], {
      cwd: fileURLToPath(new URL("../../", import.meta.url)),
      encoding: "utf8", maxBuffer: 8 * 1024 * 1024, timeout: 15_000,
      env: { PATH: process.env.PATH ?? "", TMPDIR: process.env.TMPDIR ?? "", NO_COLOR: "1", TSX_DISABLE_CACHE: "1" },
    });
    assert.equal(result.error, undefined, "crash fixture must start and finish within its budget");
    const diagnostics = result.stderr.split("\n").filter((line) =>
      !/^\(node:\d+\) ExperimentalWarning: SQLite is an experimental feature and might change at any time$/.test(line) &&
      !/^\(Use `node --trace-warnings \.\.\.` to show where the warning was created\)$/.test(line),
    ).join("\n").trim();
    assert.equal(diagnostics, "", "unexpected crash-worker diagnostic");
    return { exitCode: result.status, signal: result.signal, output: JSON.parse(result.stdout) };
  };
  const pending = run("pending-kill");
  assert.equal(pending.signal, "SIGKILL");
  assert.equal(pending.output.status.milestone.state, "awaiting_review");
  assert.deepEqual(pending.output.status.counts, { commits: 0, effects: 0 });
  const task = pending.output.status.tasks[0].request;
  const signed = reviewer.sign(reviewer.payload(task));
  reviewer.verifier.verify(signed);
  await writeFile(`${directory}/signed.json`, JSON.stringify(signed));
  const preCommit = run("commit-kill");
  assert.equal(preCommit.signal, "SIGKILL");
  assert.deepEqual(preCommit.output.visibleToWriter, { commits: 1, effects: 1 });
  const resumed = run("post-commit-kill");
  assert.equal(resumed.signal, "SIGKILL");
  assert.deepEqual(resumed.output.before.counts, { commits: 0, effects: 0 });
  assert.deepEqual(resumed.output.before.tasks[0].request, task);
  assert.equal(resumed.output.before.milestone.state, "approved");
  assert.equal(resumed.output.before.reviews[0].consumed, false);
  assert.equal(resumed.output.appliedNew, true);
  assert.equal(resumed.output.applicationReplyEmitted, false);
  assert.deepEqual(resumed.output.after.counts, { commits: 1, effects: 1 });
  const replayed = run("replay");
  assert.equal(replayed.exitCode, 0);
  assert.equal(replayed.output.receipt.alreadyApplied, true);
  assert.deepEqual(replayed.output.after.counts, { commits: 1, effects: 1 });
  assert.equal(replayed.output.publications.length, 1);
  assert.equal(Buffer.from(replayed.output.publications[0].snapshot.contents[0].base64, "base64").toString(), "frozen release, not workspace bytes\n");
  return {
    processCount: 4,
    termination: { pending: pending.signal, preCommit: preCommit.signal, postCommit: resumed.signal, replayed: replayed.exitCode },
    taskBinding: { taskId: task.taskId, snapshotDigest: task.snapshotDigest, attempt: task.attempt },
    signedReview: { reviewId: signed.payload.reviewId, alg: signed.signature.alg, keyId: signed.signature.kid, payloadSha256: sha256Hex(canonicalJson(signed.payload)) },
    pending: pending.output.status,
    preCommitWriterOnlyCounts: preCommit.output.visibleToWriter,
    recoveredBeforeRetry: resumed.output.before,
    postCommitApplicationWasNew: resumed.output.appliedNew,
    normalReplyDeliveredBeforePostCommitCrash: resumed.output.applicationReplyEmitted,
    afterRetry: resumed.output.after,
    recoveredAfterPostCommitCrash: replayed.output.before,
    replayReceipt: replayed.output.receipt,
    afterReplay: replayed.output.after,
    publications: replayed.output.publications,
    claimBoundary: "local SQLite process-crash recovery, not sudden power loss or an atomic external-system effect",
  };
}
