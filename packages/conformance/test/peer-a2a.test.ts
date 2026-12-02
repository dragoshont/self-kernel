import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  Kernel,
  KernelError,
  Store,
} from "@self/kernel";
import {
  A2APeerService,
  A2AReviewerService,
  PeerCertificateStore,
  PeerRegistry,
  loadOrCreateIdentity,
  peerRequest,
  peerRequestBytes,
  signReview,
  defaultArtifactReviewer,
  type KernelIdentity,
  type Reviewer,
  type ReviewerServiceHandle,
} from "@self/module-peer-a2a";
import { policyModule } from "./helpers.js";

const deferDecision = {
  kind: "defer" as const,
  obligation: {
    kind: "independent-review" as const,
    role: "reviewer" as const,
    count: 1,
    excludeRoles: ["worker"],
    evidence: ["test-trace.txt"],
  },
};

async function tempDir(prefix: string): Promise<string> {
  return mkdtemp(join(tmpdir(), `self-${prefix}-`));
}

async function rawStatus(
  url: string,
  identity: KernelIdentity,
  serverCert: string,
): Promise<number> {
  const target = new URL(url);
  return new Promise<number>((resolve, reject) => {
    const request = httpsRequest(
      {
        host: target.hostname,
        port: target.port,
        path: `${target.pathname}${target.search}`,
        method: "GET",
        key: identity.keyPem,
        cert: identity.certPem,
        ca: [serverCert],
        rejectUnauthorized: true,
        agent: false,
      },
      (response) => {
        response.resume();
        response.on("end", () => resolve(response.statusCode ?? 0));
      },
    );
    request.on("error", reject);
    request.end();
  });
}

async function sourceTree(dir: string, files: Record<string, string>): Promise<string> {
  const root = join(dir, `src-${randomBytes(3).toString("hex")}`);
  for (const [path, content] of Object.entries(files)) {
    const target = join(root, path);
    await mkdir(join(target, ".."), { recursive: true });
    await writeFile(target, content);
  }
  return root;
}

interface Cluster {
  dir: string;
  kernel: Kernel;
  worker: A2APeerService;
  reviewerRegistry: PeerRegistry;
  workerRegistry: PeerRegistry;
  workerCerts: PeerCertificateStore;
  reviewerIdentity: KernelIdentity;
  workerIdentity: KernelIdentity;
  runId: string;
  readonly reviewerEndpoint: string;
  restartReviewer(whileOffline?: () => Promise<void>): Promise<void>;
  close(): Promise<void>;
}

/** Reads a reviewer task's durable status as the paired worker over mTLS. */
async function pollReviewTask(
  c: Cluster,
  taskId: string,
): Promise<{ state?: string; error?: string }> {
  const response = await peerRequest({
    identity: c.workerIdentity,
    peerCertPem: c.workerCerts.get("reviewer-1")!,
    peerFingerprint: c.workerRegistry.get("reviewer-1")!.fingerprint,
    url: `${c.reviewerEndpoint}/a2a/review/${encodeURIComponent(taskId)}`,
    method: "GET",
  });
  expect(response.status).toBe(200);
  return response.json as { state?: string; error?: string };
}

/**
 * Two kernels on loopback: a worker that owns the run and a reviewer kernel that
 * owns a separate task store and key. They talk over mTLS with pinned certs.
 */
async function cluster(
  options: {
    reviewerRoles?: string[];
    evidence?: string[];
    reviewer?: Reviewer;
    maxConcurrentReviews?: number;
  } = {},
): Promise<Cluster> {
  const dir = await tempDir("a2a");
  const workerIdentity = await loadOrCreateIdentity({
    dir: join(dir, "worker"),
    kernelId: "worker-1",
    roles: ["worker"],
  });
  const reviewerIdentity = await loadOrCreateIdentity({
    dir: join(dir, "reviewer"),
    kernelId: "reviewer-1",
    roles: ["reviewer"],
  });

  const workerCerts = new PeerCertificateStore(join(dir, "worker-certs.db"));
  const reviewerCerts = new PeerCertificateStore(join(dir, "reviewer-certs.db"));
  const reviewerRegistryDb = new Store(join(dir, "reviewer-registry.db"));
  const reviewerRegistry = new PeerRegistry(reviewerRegistryDb, reviewerCerts);

  // The reviewer must trust the worker before it starts serving.
  reviewerRegistry.pair({
    peerId: "worker-1",
    certPem: workerIdentity.certPem,
    roles: ["worker"],
  });

  const reviewerOptions = {
    identity: reviewerIdentity,
    registry: reviewerRegistry,
    certStore: reviewerCerts,
    stateDir: join(dir, "reviewer-state"),
    reviewer: options.reviewer,
    maxConcurrentReviews: options.maxConcurrentReviews,
  };
  let reviewer = new A2AReviewerService(reviewerOptions);
  let reviewerHandle: ReviewerServiceHandle = await reviewer.start();

  let peer!: A2APeerService;
  const kernel = Kernel.open({
    kernelId: "worker-1",
    stateDir: join(dir, "worker-state"),
    review: {
      requestReview: (request, restrictions) => peer.requestReview(request, restrictions),
      verifyResult: (signed) => peer.verifyResult(signed),
    },
    workerSpiffeId: workerIdentity.spiffeId,
    reviewerIds: ["reviewer-1"],
  });
  const workerRegistry = new PeerRegistry(kernel.store, workerCerts);
  workerRegistry.pair({
    peerId: "reviewer-1",
    certPem: reviewerIdentity.certPem,
    roles: options.reviewerRoles ?? ["reviewer"],
    endpoint: reviewerHandle.endpoint,
  });
  peer = new A2APeerService({
    identity: workerIdentity,
    registry: workerRegistry,
    certStore: workerCerts,
    artifacts: kernel.artifacts,
    store: kernel.store,
    reviewerId: "reviewer-1",
  });
  await peer.start();

  kernel.createRun({
    runId: "run-1",
    workerKernelId: "worker-1",
    workerIdentity: "worker",
    roles: ["worker"],
  });
  kernel.registerModule(
    policyModule("self.review-policy", async () => ({
      ...deferDecision,
      obligation: {
        ...deferDecision.obligation,
        evidence: options.evidence ?? deferDecision.obligation.evidence,
      },
    })),
  );
  await kernel.activateAll("run.start");

  return {
    dir,
    kernel,
    worker: peer,
    reviewerRegistry,
    workerRegistry,
    workerCerts,
    reviewerIdentity,
    workerIdentity,
    runId: "run-1",
    get reviewerEndpoint() {
      return reviewerHandle.endpoint;
    },
    async restartReviewer(whileOffline) {
      const port = reviewerHandle.port;
      await reviewerHandle.close();
      if (whileOffline) await whileOffline();
      reviewer = new A2AReviewerService({ ...reviewerOptions, listenPort: port });
      reviewerHandle = await reviewer.start();
    },
    async close() {
      await peer.close();
      await reviewerHandle.close();
      await kernel.close();
      workerCerts.close();
      reviewerCerts.close();
      reviewerRegistryDb.close();
    },
  };
}

describe("two-kernel authenticated review over mTLS", () => {
  it("C09-07 advances a milestone only after a peer-signed, snapshot-bound approval", async () => {
    const c = await cluster();
    const source = await sourceTree(await tempDir("src"), {
      "src/main.ts": "export const answer = 42;\n",
      "test-trace.txt": "42 tests passed\n",
    });

    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(proposal.state).toBe("awaiting_review");
    const obligation = proposal.obligations[0]!;
    expect(obligation.state).toBe("dispatched");
    expect(obligation.reviewerKernelId).toBe("reviewer-1");

    const signed = await c.worker.waitForResult(obligation.taskId!, { timeoutMs: 20_000 });
    expect(signed.payload.snapshotDigest).toBe(proposal.snapshotDigest);
    expect(signed.payload.attempt).toBe(proposal.attempt);
    expect(signed.payload.verdict).toBe("approve");
    expect(signed.payload.reviewer.kernelId).toBe("reviewer-1");
    expect(signed.payload.evidence.map((item) => item.label)).toContain("snapshot-digest");

    const submission = await c.kernel.submitReview(signed);
    expect(submission.state).toBe("approved");
    const advanced = await c.kernel.advance(c.runId, "m1");
    expect(advanced.advanced).toBe(true);

    const types = c.kernel.events(c.runId).map((event) => event.type);
    expect(types).toContain("review.dispatched");
    expect(types).toContain("review.received");
    expect(types).toContain("milestone.advanced");
    await c.close();
  }, 60_000);

  it("C09-10 reviewer restart resumes the same pending task and binding", async () => {
    let attempts = 0;
    const c = await cluster({
      reviewer: async (task, context) => {
        attempts += 1;
        if (attempts === 1) return new Promise<never>(() => undefined);
        return defaultArtifactReviewer(task, context);
      },
    });
    const source = await sourceTree(await tempDir("restart"), {
      "test-trace.txt": "PASS\n",
    });
    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m-restart",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    for (let i = 0; i < 20 && attempts === 0; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    expect(attempts).toBe(1);

    // Start waiting before the endpoint disappears so a raw connection reset
    // during restart exercises the transport-retry path, not only post-restart
    // polling.
    const waiting = c.worker.waitForResult(obligation.taskId!, { timeoutMs: 20_000 });
    await c.restartReviewer(async () => {
      await expect(c.worker.pollResult(obligation.taskId!))
        .rejects.toMatchObject({ code: "ECONNREFUSED" });
      await expect(c.worker.waitForResult(obligation.taskId!, { timeoutMs: 25, intervalMs: 5 }))
        .rejects.toMatchObject({ code: "E_TIMEOUT" });
      expect(c.kernel.status(c.runId, "m-restart").milestone?.state).toBe("awaiting_review");
    });
    const signed = await waiting;
    expect(attempts).toBe(2);
    expect(signed.payload.taskId).toBe(obligation.taskId);
    expect(signed.payload.snapshotDigest).toBe(proposal.snapshotDigest);
    expect((await c.kernel.submitReview(signed)).state).toBe("approved");
    expect((await c.kernel.advance(c.runId, "m-restart")).advanced).toBe(true);
    await c.close();
  }, 60_000);

  it("C09-11 a duplicate of a terminally failed task re-arms a fresh attempt instead of a misleading ack", async () => {
    let attempts = 0;
    const c = await cluster({
      reviewer: async (task, context) => {
        attempts += 1;
        if (attempts === 1) throw new Error("first reviewer attempt failed");
        return defaultArtifactReviewer(task, context);
      },
    });
    const source = await sourceTree(await tempDir("reopen"), {
      "test-trace.txt": "PASS\n",
    });
    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m-failed-dup",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    const taskId = obligation.taskId!;

    // The crashed attempt is terminal and reports its reason to the requester;
    // nothing on the worker advanced because of it.
    let failedStatus: { state?: string; error?: string } | undefined;
    for (let i = 0; i < 100 && !failedStatus; i += 1) {
      const status = await pollReviewTask(c, taskId);
      if (status.state === "failed") failedStatus = status;
      else await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect(failedStatus?.error).toContain("first reviewer attempt failed");
    await expect(c.worker.pollResult(taskId)).rejects.toMatchObject({
      code: "E_DENIED",
      message: /review failed/,
    });

    const task = {
      taskId,
      runId: c.runId,
      milestoneId: "m-failed-dup",
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
      evidence: obligation.evidence,
      requestedBy: { kernelId: "worker-1", spiffeId: c.workerIdentity.spiffeId },
      deadlineAt: obligation.deadlineAt,
      artifactEndpoint: c.worker.endpoint!,
    };
    const pinnedReviewer = {
      peerCertPem: c.workerCerts.get("reviewer-1")!,
      peerFingerprint: c.workerRegistry.get("reviewer-1")!.fingerprint,
    };

    // Changed content stays a conflict even after a terminal failure.
    const mismatch = await peerRequest({
      identity: c.workerIdentity,
      ...pinnedReviewer,
      url: `${c.reviewerEndpoint}/a2a/review`,
      method: "POST",
      body: { task: { ...task, evidence: ["changed.txt"] } },
    });
    expect(mismatch.status).toBe(409);

    expect(c.kernel.store.getObligationByTaskId(taskId)?.state).toBe("dispatch_failed");
    const retried = await c.kernel.retryDispatch(c.runId, "m-failed-dup");
    expect(retried).toEqual([expect.objectContaining({ taskId, state: "dispatched" })]);

    // The fresh attempt yields the normal snapshot-bound result; the milestone
    // only advances through the gate after that result is submitted.
    const signed = await c.worker.waitForResult(taskId, { timeoutMs: 20_000 });
    expect(signed.payload.taskId).toBe(taskId);
    expect(signed.payload.snapshotDigest).toBe(proposal.snapshotDigest);
    expect(signed.payload.verdict).toBe("approve");
    expect(attempts).toBe(2);
    expect((await c.kernel.submitReview(signed)).state).toBe("approved");
    expect((await c.kernel.advance(c.runId, "m-failed-dup")).advanced).toBe(true);
    await c.close();
  }, 60_000);

  it("C09-14 bounds concurrent reviewer callbacks and keeps queued accepted tasks durable", async () => {
    let started = 0;
    let active = 0;
    let maxActive = 0;
    const gates = new Map<string, PromiseWithResolvers<void>>();
    const c = await cluster({
      maxConcurrentReviews: 1,
      reviewer: async (task) => {
        started += 1;
        active += 1;
        maxActive = Math.max(maxActive, active);
        const gate = Promise.withResolvers<void>();
        gates.set(task.taskId, gate);
        await gate.promise;
        active -= 1;
        return {
          verdict: "approve" as const,
          findings: [],
          evidence: [{ label: "snapshot-digest", digest: task.snapshotDigest }],
        };
      },
    });
    const dir = await tempDir("capacity");
    const first = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m-a",
      sourceDir: await sourceTree(dir, { "test-trace.txt": "A\n" }),
    });
    const second = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m-b",
      sourceDir: await sourceTree(dir, { "test-trace.txt": "B\n" }),
    });
    const taskA = first.obligations[0]!.taskId!;
    const taskB = second.obligations[0]!.taskId!;
    expect(first.obligations[0]!.state).toBe("dispatched");
    expect(second.obligations[0]!.state).toBe("dispatched");

    // Only maxConcurrentReviews callbacks run; the second accepted task waits
    // with its durable `accepted` state, so the ack was honest and it is lost
    // by no crash.
    for (let i = 0; i < 100 && started < 1; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    expect(started).toBe(1);
    expect((await pollReviewTask(c, taskB)).state).toBe("accepted");

    // Freeing the slot starts the queued task; both complete.
    gates.get(taskA)!.resolve();
    for (let i = 0; i < 100 && started < 2; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    expect(started).toBe(2);
    gates.get(taskB)!.resolve();

    const resultA = await c.worker.waitForResult(taskA, { timeoutMs: 20_000 });
    const resultB = await c.worker.waitForResult(taskB, { timeoutMs: 20_000 });
    expect(resultA.payload.verdict).toBe("approve");
    expect(resultB.payload.verdict).toBe("approve");
    expect(resultB.payload.snapshotDigest).toBe(second.snapshotDigest);
    expect(maxActive).toBe(1);
    await c.close();
  }, 60_000);

  it.runIf(process.platform === "linux")(
    "C09-14 a Linux reviewer can finish a remote task while its local kernel advances independently",
    async () => {
      const reviewerStarted = Promise.withResolvers<void>();
      const releaseReview = Promise.withResolvers<void>();
      const c = await cluster({
        reviewer: async (task, context) => {
          reviewerStarted.resolve();
          await releaseReview.promise;
          return defaultArtifactReviewer(task, context);
        },
      });
      const local = Kernel.open({
        kernelId: "reviewer-1", stateDir: join(c.dir, "reviewer-state", "local"),
      });
      const milestoneId = "shared-milestone";
      try {
        const remoteSource = await sourceTree(c.dir, { "test-trace.txt": "REMOTE PASS\n" });
        const remote = await c.kernel.proposeMilestone({
          runId: c.runId, milestoneId, sourceDir: remoteSource,
        });
        await reviewerStarted.promise;
        expect(remote.state).toBe("awaiting_review");

        local.createRun({
          runId: c.runId,
          workerKernelId: "reviewer-1",
          workerIdentity: "local",
          roles: ["worker"],
        });
        const localSource = await sourceTree(c.dir, { "test-trace.txt": "LOCAL PASS\n" });
        const localProposal = await local.proposeMilestone({
          runId: c.runId, milestoneId, sourceDir: localSource,
        });
        expect(localProposal.snapshotDigest).not.toBe(remote.snapshotDigest);
        expect(await local.advance(c.runId, milestoneId)).toMatchObject({ advanced: true });
        expect(c.kernel.status(c.runId, milestoneId).milestone?.state).toBe("awaiting_review");

        releaseReview.resolve();
        const result = await c.worker.waitForResult(remote.obligations[0]!.taskId!);
        expect(result.payload.snapshotDigest).toBe(remote.snapshotDigest);
        expect(await c.kernel.submitReview(result)).toMatchObject({ state: "approved" });
        expect(await c.kernel.advance(c.runId, milestoneId)).toMatchObject({ advanced: true });
        expect(local.status(c.runId, milestoneId).milestone).toMatchObject({
          state: "advanced", snapshotDigest: localProposal.snapshotDigest,
        });
      } finally {
        releaseReview.resolve();
        await local.close();
        await c.close();
      }
    },
    60_000,
  );

  it("C09-07 the reviewer rejects a snapshot missing required evidence", async () => {
    const c = await cluster({ evidence: ["coverage-report.json"] });
    const source = await sourceTree(await tempDir("src"), { "src/main.ts": "x\n" });
    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    const signed = await c.worker.waitForResult(obligation.taskId!, { timeoutMs: 20_000 });
    expect(signed.payload.verdict).toBe("reject");
    expect(signed.payload.findings.map((finding) => finding.code)).toContain(
      "missing_evidence",
    );

    const submission = await c.kernel.submitReview(signed);
    expect(submission.state).toBe("rejected");
    await expect(c.kernel.advance(c.runId, "m1")).rejects.toMatchObject({
      code: "E_DENIED",
    });
    await c.close();
  }, 60_000);

  it("C09-12 rejects an approval signed by a different key claiming the same identity", async () => {
    const c = await cluster();
    const dir = await tempDir("forge");
    const source = await sourceTree(dir, { "test-trace.txt": "ok\n" });
    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    // Same kernelId and SPIFFE id, but a freshly generated key pair.
    const forger = await loadOrCreateIdentity({
      dir: join(dir, "forger"),
      kernelId: "reviewer-1",
      roles: ["reviewer"],
    });
    expect(forger.fingerprint).not.toBe(c.workerRegistry.get("reviewer-1")!.fingerprint);
    const signed = await signReview(forger, {
      reviewId: "rev_forged",
      taskId: proposal.obligations[0]!.taskId!,
      runId: c.runId,
      milestoneId: "m1",
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
      reviewer: {
        kernelId: "reviewer-1",
        spiffeId: forger.spiffeId,
        role: "reviewer",
      },
      verdict: "approve",
      findings: [],
      evidence: [],
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    await expect(c.kernel.submitReview(signed)).rejects.toThrow(KernelError);
    await c.close();
  }, 60_000);

  it("C09-04 separates transport identity from authorization when serving artifacts", async () => {
    const c = await cluster();
    const dir = await tempDir("roles");
    const source = await sourceTree(dir, { "test-trace.txt": "ok\n" });
    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    const builder = await loadOrCreateIdentity({
      dir: join(dir, "builder"),
      kernelId: "builder-1",
      roles: ["worker"],
    });
    const taskId = proposal.obligations[0]!.taskId!;
    const target = `${c.worker.endpoint!}/a2a/artifacts/${proposal.snapshotDigest}/manifest?taskId=${encodeURIComponent(taskId)}`;
    // The client pins the worker's certificate: it is the server here.
    const pinned = {
      peerCertPem: c.workerIdentity.certPem,
      peerFingerprint: c.workerIdentity.fingerprint,
    };

    expect(
      await rawStatus(target, c.reviewerIdentity, c.workerIdentity.certPem),
    ).toBe(426);

    const allowed = await peerRequest({
      identity: c.reviewerIdentity,
      ...pinned,
      url: target,
    });
    expect(allowed.status).toBe(200);
    expect(allowed.json).toMatchObject({ digest: proposal.snapshotDigest });

    const unassignedSource = await sourceTree(dir, { "other.txt": "not assigned" });
    const unassigned = await c.kernel.artifacts.createSnapshot({
      runId: "another-run",
      milestoneId: "another-milestone",
      sourceDir: unassignedSource,
    });
    const unassignedResponse = await peerRequest({
      identity: c.reviewerIdentity,
      ...pinned,
      url: `${c.worker.endpoint}/a2a/artifacts/${unassigned.digest}/manifest?taskId=${encodeURIComponent(taskId)}`,
    });
    expect(unassignedResponse.status).toBe(403);

    // An unpaired client never completes the TLS handshake.
    await expect(
      peerRequest({ identity: builder, ...pinned, url: target }),
    ).rejects.toThrow();

    // Paired but lacking the reviewer role: the handshake succeeds, then the
    // authorization layer denies. Discovery and permission stay distinct steps.
    c.workerRegistry.pair({
      peerId: "builder-1",
      certPem: builder.certPem,
      roles: ["worker"],
    });
    c.worker.reloadTrust();
    const forbidden = await peerRequest({ identity: builder, ...pinned, url: target });
    expect(forbidden.status).toBe(403);
    expect(forbidden.json).toMatchObject({ error: /reviewer/ });

    const unknownSnapshot = await peerRequest({
      identity: c.reviewerIdentity,
      ...pinned,
      url: `${c.worker.endpoint!}/a2a/artifacts/${"0".repeat(64)}/manifest`,
    });
    expect(unknownSnapshot.status).toBe(404);
    await c.close();
  }, 60_000);

  it("C09-07 serves evidence bytes that match the manifest digest", async () => {
    const c = await cluster();
    const dir = await tempDir("src");
    const source = await sourceTree(dir, { "test-trace.txt": "PASS 12 tests\n" });
    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    const taskId = proposal.obligations[0]!.taskId!;
    const fetched = await peerRequestBytes({
      identity: c.reviewerIdentity,
      peerCertPem: c.workerIdentity.certPem,
      peerFingerprint: c.workerIdentity.fingerprint,
      url: `${c.worker.endpoint!}/a2a/artifacts/${proposal.snapshotDigest}/file?taskId=${encodeURIComponent(taskId)}&path=test-trace.txt`,
    });
    expect(fetched.status).toBe(200);
    expect(fetched.body.toString("utf8")).toBe("PASS 12 tests\n");

    const traversal = await peerRequestBytes({
      identity: c.reviewerIdentity,
      peerCertPem: c.workerIdentity.certPem,
      peerFingerprint: c.workerIdentity.fingerprint,
      url: `${c.worker.endpoint!}/a2a/artifacts/${proposal.snapshotDigest}/file?taskId=${encodeURIComponent(taskId)}&path=../../etc/passwd`,
    });
    expect(traversal.status).toBe(404);
    await c.close();
  }, 60_000);

  it("C09-12 exact-certificate re-pair cannot revive a revoked approved review", async () => {
    const c = await cluster();
    const source = await sourceTree(await tempDir("revived-review"), { "test-trace.txt": "PASS\n" });
    const proposal = await c.kernel.proposeMilestone({
      runId: c.runId, milestoneId: "m-revoked-proof", sourceDir: source,
    });
    const signed = await c.worker.waitForResult(proposal.obligations[0]!.taskId!, { timeoutMs: 20_000 });
    expect((await c.kernel.submitReview(signed)).state).toBe("approved");
    c.workerRegistry.revoke("reviewer-1");
    expect(() => c.workerRegistry.pair({
      peerId: "reviewer-1", certPem: c.reviewerIdentity.certPem,
      roles: ["reviewer"], endpoint: c.reviewerEndpoint,
    })).toThrow(/revoked peer certificate fingerprints/);
    await expect(c.kernel.advance(c.runId, "m-revoked-proof")).rejects.toMatchObject({
      code: "E_STALE_APPROVAL",
    });
    await c.close();
  }, 60_000);

  it("C09-12 revocation removes transport authority once the trust bundle is reloaded", async () => {
    const c = await cluster();
    const url = `${c.worker.endpoint!}/a2a/artifacts/${"0".repeat(64)}/manifest`;
    // The client pins the worker's certificate: it is the server here.
    const pinned = {
      peerCertPem: c.workerIdentity.certPem,
      peerFingerprint: c.workerIdentity.fingerprint,
    };
    const before = await peerRequest({ identity: c.reviewerIdentity, ...pinned, url });
    expect(before.status).toBe(404);

    c.workerRegistry.revoke("reviewer-1");
    c.worker.reloadTrust();
    await expect(
      peerRequest({ identity: c.reviewerIdentity, ...pinned, url }),
    ).rejects.toThrow();
    await c.close();
  }, 60_000);
});

describe("peer identity and pairing", () => {
  it("C09-12 pairs idempotently and refuses a peer id that conflicts with the certificate", async () => {
    const dir = await tempDir("pair");
    const identity = await loadOrCreateIdentity({
      dir: join(dir, "a"),
      kernelId: "a",
      roles: ["reviewer"],
    });
    const db = new Store(join(dir, "kernel.db"));
    const certs = new PeerCertificateStore(join(dir, "certs.db"));
    const registry = new PeerRegistry(db, certs);
    registry.pair({ peerId: "a", certPem: identity.certPem, roles: ["reviewer"] });
    const first = registry.get("a")!;
    registry.pair({ peerId: "a", certPem: identity.certPem, roles: ["reviewer"] });
    expect(registry.get("a")).toMatchObject({
      peerId: "a",
      fingerprint: first.fingerprint,
      pairedAt: first.pairedAt,
    });
    expect(certs.get("a")).toBe(identity.certPem);
    // A peer id that contradicts the certificate SPIFFE id is refused, so a
    // compromised peer cannot claim another kernel's identity.
    expect(() =>
      registry.pair({ peerId: "b", certPem: identity.certPem, roles: ["reviewer"] }),
    ).toThrow(/SPIFFE id/);
    expect(() =>
      registry.pair({ peerId: "a", certPem: identity.certPem, roles: [] }),
    ).toThrow(/at least one role/);
    db.close();
    certs.close();
  });

  it("C09-12 retires legacy peer identities after pre-tombstone rotations on reopen", async () => {
    const dir = await tempDir("legacy-rotation");
    const old = await loadOrCreateIdentity({
      dir: join(dir, "old"), kernelId: "legacy-rotated", roles: ["reviewer"],
    });
    const current = await loadOrCreateIdentity({
      dir: join(dir, "current"), kernelId: "legacy-rotated", roles: ["reviewer"],
    });
    const fresh = await loadOrCreateIdentity({
      dir: join(dir, "fresh"), kernelId: "fresh-identity", roles: ["reviewer"],
    });
    const path = join(dir, "legacy.db");
    const legacyDb = new DatabaseSync(path);
    legacyDb.exec(`CREATE TABLE peers (
      peer_id TEXT PRIMARY KEY, spiffe_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
      roles TEXT NOT NULL, trust_domain TEXT NOT NULL, endpoint TEXT,
      paired_at TEXT NOT NULL, revoked_at TEXT
    )`);
    legacyDb.prepare(
      "INSERT INTO peers VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).run("legacy-rotated", current.spiffeId, current.fingerprint,
      JSON.stringify(["reviewer"]), "self.local", null, new Date().toISOString(), null);
    legacyDb.close();

    const reopened = Store.open(path);
    expect(reopened.isPeerIdentityRetired("legacy-rotated")).toBe(true);
    expect(reopened.getPeer("legacy-rotated")?.revokedAt).toBeTruthy();
    const registry = new PeerRegistry(reopened);
    expect(() => registry.pair({
      peerId: "legacy-rotated", certPem: old.certPem, roles: ["reviewer"],
    })).toThrow(/legacy peer identity retired/);
    expect(() => registry.pair({
      peerId: "legacy-rotated", certPem: current.certPem, roles: ["reviewer"],
    })).toThrow(/legacy peer identity retired/);
    registry.pair({ peerId: "fresh-identity", certPem: fresh.certPem, roles: ["reviewer"] });
    expect(registry.get("fresh-identity")?.revokedAt).toBeUndefined();
    reopened.close();
  });

  it("C09-12 retires identities from a tombstone-only intermediate store", async () => {
    const dir = await tempDir("tombstone-intermediate");
    const old = await loadOrCreateIdentity({
      dir: join(dir, "old"), kernelId: "intermediate", roles: ["reviewer"],
    });
    const current = await loadOrCreateIdentity({
      dir: join(dir, "current"), kernelId: "intermediate", roles: ["reviewer"],
    });
    const path = join(dir, "intermediate.db");
    const intermediate = new DatabaseSync(path);
    intermediate.exec(`
      CREATE TABLE peers (
        peer_id TEXT PRIMARY KEY, spiffe_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
        roles TEXT NOT NULL, trust_domain TEXT NOT NULL, endpoint TEXT,
        paired_at TEXT NOT NULL, revoked_at TEXT
      );
      CREATE TABLE peer_revocations (
        fingerprint TEXT PRIMARY KEY, peer_id TEXT NOT NULL,
        spiffe_id TEXT NOT NULL, revoked_at TEXT NOT NULL
      );
    `);
    intermediate.prepare(
      "INSERT INTO peers VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).run("intermediate", current.spiffeId, current.fingerprint,
      JSON.stringify(["reviewer"]), "self.local", null, new Date().toISOString(), null);
    intermediate.prepare(
      "INSERT INTO peer_revocations VALUES (?, ?, ?, ?)",
    ).run(old.fingerprint, "intermediate", old.spiffeId, new Date().toISOString());
    intermediate.close();

    const reopened = Store.open(path);
    expect(reopened.isPeerIdentityRetired("intermediate")).toBe(true);
    const registry = new PeerRegistry(reopened);
    expect(() => registry.pair({
      peerId: "intermediate", certPem: old.certPem, roles: ["reviewer"],
    })).toThrow(/legacy peer identity retired/);
    expect(() => registry.pair({
      peerId: "intermediate", certPem: current.certPem, roles: ["reviewer"],
    })).toThrow(/legacy peer identity retired/);
    reopened.close();
  });

  it("C09-12 backfills durable tombstones for legacy revoked peer rows on reopen", async () => {
    const dir = await tempDir("legacy-revocation");
    const identity = await loadOrCreateIdentity({
      dir: join(dir, "legacy"), kernelId: "legacy", roles: ["reviewer"],
    });
    const path = join(dir, "kernel.db");
    const legacy = Store.open(path);
    legacy.upsertPeer({
      peerId: "legacy", spiffeId: identity.spiffeId, fingerprint: identity.fingerprint,
      roles: ["reviewer"], trustDomain: "self.local", pairedAt: new Date().toISOString(),
      revokedAt: new Date().toISOString(),
    });
    legacy.close();
    const reopened = Store.open(path);
    expect(reopened.isPeerFingerprintRevoked(identity.fingerprint)).toBe(true);
    const registry = new PeerRegistry(reopened);
    expect(() => registry.pair({
      peerId: "legacy", certPem: identity.certPem, roles: ["reviewer"],
    })).toThrow(/revoked peer certificate fingerprints/);
    reopened.close();
  });

  it("C09-12 rejects a peer id that does not match the certificate SPIFFE id", async () => {
    const dir = await tempDir("spiffe");
    const identity = await loadOrCreateIdentity({
      dir: join(dir, "a"),
      kernelId: "a",
      roles: ["reviewer"],
    });
    const db = new Store(join(dir, "kernel.db"));
    const registry = new PeerRegistry(db);
    expect(() =>
      registry.pair({ peerId: "evil", certPem: identity.certPem, roles: ["reviewer"] }),
    ).toThrow(/SPIFFE id/);
    expect(() =>
      registry.pair({
        peerId: "a",
        certPem: identity.certPem,
        roles: ["reviewer"],
        trustDomain: "other.local",
      }),
    ).toThrow(/trust domain/);
    db.close();
  });

  it("C09-12 allows a fresh key only after revocation without reviving revoked fingerprints", async () => {
    const dir = await tempDir("rotate");
    const identity = await loadOrCreateIdentity({
      dir: join(dir, "a"),
      kernelId: "a",
      roles: ["reviewer"],
    });
    const rotated = await loadOrCreateIdentity({
      dir: join(dir, "a2"),
      kernelId: "a",
      roles: ["reviewer"],
    });
    const db = new Store(join(dir, "kernel.db"));
    const certs = new PeerCertificateStore(join(dir, "certs.db"));
    const registry = new PeerRegistry(db, certs);
    registry.pair({ peerId: "a", certPem: identity.certPem, roles: ["reviewer"] });
    expect(() =>
      registry.pair({ peerId: "a", certPem: rotated.certPem, roles: ["reviewer"] }),
    ).toThrow(/key changed/);
    registry.revoke("a");
    expect(() =>
      registry.pair({ peerId: "a", certPem: identity.certPem, roles: ["reviewer"] }),
    ).toThrow(/revoked peer certificate fingerprints/);
    registry.pair({ peerId: "a", certPem: rotated.certPem, roles: ["reviewer"] });
    expect(registry.get("a")?.fingerprint).toBe(rotated.fingerprint);
    registry.revoke("a");
    expect(() =>
      registry.pair({ peerId: "a", certPem: identity.certPem, roles: ["reviewer"] }),
    ).toThrow(/revoked peer certificate fingerprints/);
    expect(() =>
      registry.pair({ peerId: "a", certPem: rotated.certPem, roles: ["reviewer"] }),
    ).toThrow(/revoked peer certificate fingerprints/);
    expect(registry.get("a")?.revokedAt).toBeTruthy();
    db.close();
    certs.close();
  });

  it("C09-12 fails the handshake for an unpaired client and on a pinned-fingerprint mismatch", async () => {
    const c = await cluster();
    const dir = await tempDir("stranger");
    const stranger = await loadOrCreateIdentity({
      dir: join(dir, "stranger"),
      kernelId: "stranger",
      roles: ["reviewer"],
    });
    const url = `${c.worker.endpoint!}/a2a/artifacts/${"0".repeat(64)}/manifest`;
    // The client pins the worker's certificate: it is the server here.
    const pinned = {
      peerCertPem: c.workerIdentity.certPem,
      peerFingerprint: c.workerIdentity.fingerprint,
    };
    await expect(peerRequest({ identity: stranger, ...pinned, url })).rejects.toThrow();
    await expect(
      peerRequest({
        identity: c.reviewerIdentity,
        peerCertPem: pinned.peerCertPem,
        peerFingerprint: "f".repeat(64),
        url,
      }),
    ).rejects.toThrow(/fingerprint mismatch/);
    await c.close();
  }, 60_000);
});
