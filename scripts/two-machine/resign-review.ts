#!/usr/bin/env node

/**
 * Test-only evidence helper. It re-signs an existing, valid review payload with
 * the private key in one explicitly selected identity directory. Private keys
 * never leave that machine. MAI uses this only to produce stale/forged fixture
 * variants after a completed two-machine run.
 */

import { readFile, writeFile } from "node:fs/promises";
import { isSignedReviewResult } from "@self/contracts";
import { loadOrCreateIdentity, signReview } from "@self/module-peer-a2a";

interface Args {
  identityDir?: string;
  input?: string;
  output?: string;
  reviewId?: string;
  claimSigner?: boolean;
  taskId?: string;
  runId?: string;
  milestoneId?: string;
  snapshotDigest?: string;
  attempt?: number;
  refreshTimes?: boolean;
}

function parse(argv: string[]): Args {
  const args: Args = {};
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index]!;
    if (!token.startsWith("--")) throw new Error(`unexpected argument ${token}`);
    const equal = token.indexOf("=");
    const name = equal >= 0 ? token.slice(2, equal) : token.slice(2);
    const value = equal >= 0 ? token.slice(equal + 1) : argv[++index];
    if (value === undefined) throw new Error(`--${name} requires a value`);
    switch (name) {
      case "identity-dir":
        args.identityDir = value;
        break;
      case "input":
        args.input = value;
        break;
      case "output":
        args.output = value;
        break;
      case "review-id":
        args.reviewId = value;
        break;
      case "task-id":
        args.taskId = value;
        break;
      case "run-id":
        args.runId = value;
        break;
      case "milestone-id":
        args.milestoneId = value;
        break;
      case "snapshot-digest":
        args.snapshotDigest = value;
        break;
      case "attempt":
        args.attempt = Number(value);
        if (!Number.isInteger(args.attempt) || args.attempt < 1) {
          throw new Error("--attempt must be a positive integer");
        }
        break;
      case "claim-signer":
        args.claimSigner = value === "true";
        break;
      case "refresh-times":
        args.refreshTimes = value === "true";
        break;
      default:
        throw new Error(`unknown option --${name}`);
    }
  }
  return args;
}

const args = parse(process.argv.slice(2));
if (!args.identityDir || !args.input || !args.output || !args.reviewId) {
  throw new Error(
    "usage: resign-review.ts --identity-dir DIR --input FILE --output FILE --review-id ID [--claim-signer true] [--task-id ID --run-id ID --milestone-id ID --snapshot-digest HEX --attempt N --refresh-times true]", 
  );
}

const previousValue: unknown = JSON.parse(await readFile(args.input, "utf8"));
if (!isSignedReviewResult(previousValue)) {
  throw new Error("input is not a valid signed review envelope");
}
const meta = JSON.parse(
  await readFile(`${args.identityDir}/identity.json`, "utf8"),
) as { kernelId: string; roles: string[] };
const identity = await loadOrCreateIdentity({
  dir: args.identityDir,
  kernelId: meta.kernelId,
  roles: meta.roles,
});

const payload = {
  ...previousValue.payload,
  reviewId: args.reviewId,
  taskId: args.taskId ?? previousValue.payload.taskId,
  runId: args.runId ?? previousValue.payload.runId,
  milestoneId: args.milestoneId ?? previousValue.payload.milestoneId,
  snapshotDigest: args.snapshotDigest ?? previousValue.payload.snapshotDigest,
  attempt: args.attempt ?? previousValue.payload.attempt,
  ...(args.refreshTimes
    ? {
        issuedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 4 * 60_000).toISOString(),
      }
    : {}),
  reviewer: args.claimSigner
    ? {
        kernelId: identity.kernelId,
        spiffeId: identity.spiffeId,
        role: "reviewer" as const,
      }
    : previousValue.payload.reviewer,
};
const signed = await signReview(identity, payload);
await writeFile(args.output, `${JSON.stringify(signed, null, 2)}\n`, {
  mode: 0o600,
});
console.log(
  JSON.stringify(
    {
      output: args.output,
      reviewId: signed.payload.reviewId,
      taskId: signed.payload.taskId,
      snapshotDigest: signed.payload.snapshotDigest,
      signerKid: signed.signature.kid,
      claimedReviewer: signed.payload.reviewer.kernelId,
      claimSigner: args.claimSigner === true,
    },
    null,
    2,
  ),
);
