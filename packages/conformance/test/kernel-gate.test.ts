import { describe, expect, it, vi } from "vitest";
import { createPiAdapter } from "@self/module-pi-adapter";
import activateUnsupportedPi, {
  PINNED_REVISION as UNSUPPORTED_PI_REVISION,
} from "../../modules/pi-adapter/src/pinned/pi-transform.js";
import { Kernel, KernelError } from "@self/kernel";
import {
  createTestKernel,
  makeArtifacts,
  policyModule,
  policyManifest,
} from "./helpers.js";

const deferDecision = {
  kind: "defer" as const,
  obligation: {
    kind: "independent-review" as const,
    role: "reviewer" as const,
    count: 1,
    excludeRoles: ["worker"],
    evidence: ["snapshot-digest"],
  },
};

describe("protected milestone transition", () => {
  it("C09-06 denies the transition when a policy module denies", async () => {
    const { kernel, dir, runId } = await createTestKernel({
      modules: [
        policyModule("test.deny", async () => ({
          kind: "deny",
          reason: "policy says no",
        })),
      ],
    });
    const source = await makeArtifacts(dir, { "a.txt": "hello" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(proposal.state).toBe("denied");
    expect(proposal.blocked).toBe(false);
    await expect(kernel.advance(runId, "m1")).rejects.toMatchObject({
      code: "E_DENIED",
    });
    await kernel.close();
  });

  it("C09-06 an explicit denial wins without creating an unreachable defer obligation", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [
        policyModule("test.defer", async () => deferDecision, { priority: 10 }),
        policyModule(
          "test.deny",
          async () => ({ kind: "deny", reason: "explicit veto" }),
          { priority: 20 },
        ),
      ],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-deny-wins",
      sourceDir: source,
    });
    expect(proposal.state).toBe("denied");
    expect(proposal.obligations).toHaveLength(0);
    expect(review.requests).toHaveLength(0);
    await kernel.close();
  });

  it("C09-07 blocks while a deferred review is pending and advances only after approval", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const source = await makeArtifacts(dir, { "test-trace.txt": "PASS" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(proposal.state).toBe("awaiting_review");
    expect(proposal.blocked).toBe(true);
    expect(kernel.store.getRun(runId)?.status).toBe("blocked");
    await expect(kernel.advance(runId, "m1")).rejects.toMatchObject({
      code: "E_DENIED",
    });

    const obligation = proposal.obligations[0]!;
    expect(obligation.taskId).toBeTruthy();
    const signed = await review.sign({
      taskId: obligation.taskId!,
      runId,
      milestoneId: "m1",
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
    });
    const submission = await kernel.submitReview(signed);
    expect(submission.state).toBe("approved");
    expect(submission.approvals).toBe(1);

    const advanced = await kernel.advance(runId, "m1");
    expect(advanced.advanced).toBe(true);
    expect(advanced.alreadyApplied).toBe(false);
    const again = await kernel.advance(runId, "m1");
    expect(again.alreadyApplied).toBe(true);
    await kernel.close();
  });

  it("C09-07 multiple policy obligations all remain mandatory before approval", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [
        policyModule("test.review.one", async () => deferDecision),
        policyModule("test.review.two", async () => deferDecision),
      ],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-many",
      sourceDir: source,
    });
    expect(proposal.obligations).toHaveLength(2);
    expect(proposal.state).toBe("awaiting_review");

    for (const [index, obligation] of proposal.obligations.entries()) {
      const signed = await review.sign({
        taskId: obligation.taskId!,
        runId,
        milestoneId: "m-many",
        snapshotDigest: proposal.snapshotDigest,
        attempt: proposal.attempt,
      });
      const submission = await kernel.submitReview(signed);
      expect(submission.obligationState).toBe("satisfied");
      expect(submission.state).toBe(index === 0 ? "awaiting_review" : "approved");
    }
    const advanced = await kernel.advance(runId, "m-many");
    expect(advanced.state).toBe("advanced");
    await kernel.close();
  });

  it("C09-11 rejects duplicate delivery of the same review", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    const signed = await review.sign({
      taskId: obligation.taskId!,
      runId,
      milestoneId: "m1",
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
    });
    await kernel.submitReview(signed);
    await expect(kernel.submitReview(signed)).rejects.toMatchObject({
      code: "E_DUPLICATE",
    });
    await kernel.close();
  });

  it("C09-11 rejects a malformed review payload at the kernel boundary", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-malformed",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    const signed = await review.sign({
      taskId: obligation.taskId!,
      runId,
      milestoneId: "m-malformed",
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
    });
    for (const change of [
      { attempt: 0 },
      { findings: [{ code: "fixture", severity: ["blocking"], message: "Malformed severity" }] },
      { findings: new Array(1) },
      { evidence: new Array(1) },
    ]) {
      const malformed = { ...signed, payload: Object.assign({}, signed.payload, change) };
      await expect(kernel.submitReview(malformed)).rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    }
    await expect(kernel.submitReview(signed)).resolves.toMatchObject({ state: "approved" });
    await kernel.close();
  });

  it("C09-11 rejects self-approval by the worker kernel", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    await review.addReviewer({ peerId: "worker-1", roles: ["reviewer"] });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    const signed = await review.sign(
      {
        taskId: obligation.taskId!,
        runId,
        milestoneId: "m1",
        snapshotDigest: proposal.snapshotDigest,
        attempt: proposal.attempt,
      },
      { reviewerId: "worker-1" },
    );
    await expect(kernel.submitReview(signed)).rejects.toMatchObject({
      code: "E_DENIED",
    });
    await kernel.close();
  });

  it("C09-11 revocation after approval makes the authority stale before advance", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-revoked",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    const signed = await review.sign({
      taskId: obligation.taskId!,
      runId,
      milestoneId: "m-revoked",
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
    });
    expect((await kernel.submitReview(signed)).state).toBe("approved");
    const paired = kernel.store.getPeer("reviewer-1")!;
    kernel.revokeReviewer("reviewer-1");
    await expect(kernel.advance(runId, "m-revoked")).rejects.toMatchObject({
      code: "E_STALE_APPROVAL",
    });
    // Re-pairing the same key must not revive an old approval.
    expect(() => kernel.pairReviewer(paired)).toThrowError(/revoked reviewer fingerprints/);
    await expect(kernel.advance(runId, "m-revoked")).rejects.toMatchObject({ code: "E_STALE_APPROVAL" });
    await kernel.close();
  });

  it("C09-11 only the assigned paired reviewer can decide a dispatched task", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    await review.addReviewer({ peerId: "reviewer-2" });
    const milestoneId = "m-assigned";
    const proposal = await kernel.proposeMilestone({
      runId, milestoneId, sourceDir: await makeArtifacts(dir, { "a.txt": "x" }),
    });
    const request = {
      taskId: proposal.obligations[0]!.taskId!,
      runId,
      milestoneId,
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
    };
    await expect(kernel.submitReview(await review.sign(request, { reviewerId: "reviewer-2" })))
      .rejects.toMatchObject({ code: "E_DENIED" });
    expect(kernel.status(runId, milestoneId).approvals).toHaveLength(0);
    const result = await kernel.submitReview(await review.sign(request));
    expect(result.state).toBe("approved");
    await kernel.close();
  });

  it("C09-11 an expired result does not discard a still-pending review", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const milestoneId = "m-expired-result";
    const proposal = await kernel.proposeMilestone({
      runId, milestoneId, sourceDir: await makeArtifacts(dir, { "a.txt": "x" }),
    });
    const request = review.requests[0]!;
    const expired = await review.sign(request, {
      issuedAt: new Date(Date.now() - 60_000).toISOString(),
      expiresAt: new Date(Date.now() - 30_000).toISOString(),
    });
    await expect(kernel.submitReview(expired)).rejects.toMatchObject({ code: "E_STALE_APPROVAL" });
    expect(kernel.status(runId, milestoneId).obligations[0]?.id).toBe(proposal.obligations[0]?.id);
    expect(kernel.status(runId, milestoneId).milestone?.state).toBe("awaiting_review");
    expect((await kernel.submitReview(await review.sign(request))).state).toBe("approved");
    await kernel.close();
  });

  it("C09-07 a valid signature does not replace the evidence the policy required", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => ({
        ...deferDecision,
        obligation: { ...deferDecision.obligation, evidence: ["snapshot-digest", "test-trace"] },
      }))],
    });
    const milestoneId = "m-evidence";
    await kernel.proposeMilestone({
      runId, milestoneId, sourceDir: await makeArtifacts(dir, { "test-trace.txt": "PASS" }),
    });
    // The review port signs the snapshot digest, but does not include the trace.
    await expect(kernel.submitReview(await review.sign(review.requests[0]!)))
      .rejects.toMatchObject({ code: "E_INVALID_RESULT" });
    expect(kernel.status(runId, milestoneId).milestone?.state).toBe("awaiting_review");
    await kernel.close();
  });

  it("C09-09 cancellation during policy activation prevents the tool effect", async () => {
    const executor = vi.fn(async () => ({ actionId: "during-init", status: "succeeded" as const }));
    const { kernel, runId } = await createTestKernel({ toolExecutor: executor });
    const activation = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<void>();
    const module = policyModule("test.cancel-activation", async () => ({ kind: "allow" }));
    kernel.registerModule({
      ...module,
      async init() {
        entered.resolve();
        await activation.promise;
      },
    });
    const tool = kernel.executeTool({ runId, action: { actionId: "during-init", kind: "read", payload: {} } });
    await entered.promise;
    kernel.cancelRun(runId);
    activation.resolve();
    await expect(tool).resolves.toMatchObject({ status: "cancelled" });
    expect(executor).not.toHaveBeenCalled();
    await kernel.close();
  });

  it("C09-11 rejects a reviewer whose paired roles include an excluded worker role", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    await review.addReviewer({
      peerId: "reviewer-worker",
      roles: ["worker", "reviewer"],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-role",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    const signed = await review.sign(
      {
        taskId: obligation.taskId!,
        runId,
        milestoneId: "m-role",
        snapshotDigest: proposal.snapshotDigest,
        attempt: proposal.attempt,
      },
      { reviewerId: "reviewer-worker" },
    );
    await expect(kernel.submitReview(signed)).rejects.toMatchObject({ code: "E_DENIED" });
    await kernel.close();
  });

  it("C09-11 rejects an approval for an older snapshot after an edit", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const v1 = await makeArtifacts(dir, { "a.txt": "one" });
    const first = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: v1,
    });
    const obligation = first.obligations[0]!;
    const oldReview = await review.sign({
      taskId: obligation.taskId!,
      runId,
      milestoneId: "m1",
      snapshotDigest: first.snapshotDigest,
      attempt: first.attempt,
    });
    await kernel.submitReview(oldReview);

    const v2 = await makeArtifacts(dir, { "a.txt": "two" });
    const second = await kernel.recordEdit({
      runId,
      milestoneId: "m1",
      sourceDir: v2,
    });
    expect(second.snapshotDigest).not.toBe(first.snapshotDigest);
    expect(second.attempt).toBe(first.attempt + 1);

    const staleReview = await review.sign({
      taskId: obligation.taskId!,
      runId,
      milestoneId: "m1",
      snapshotDigest: first.snapshotDigest,
      attempt: first.attempt,
    });
    await expect(kernel.submitReview(staleReview)).rejects.toMatchObject({
      code: "E_STALE_APPROVAL",
    });
    await expect(kernel.advance(runId, "m1")).rejects.toMatchObject({
      code: "E_DENIED",
    });
    await kernel.close();
  });

  it("C09-08 denies when a required policy module crashes", async () => {
    const { kernel, dir, runId } = await createTestKernel({
      modules: [
        policyModule("test.crash", async () => {
          throw new Error("boom");
        }),
      ],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(proposal.state).toBe("denied");
    expect(proposal.decisions[0]?.decision.kind).toBe("failure");
    await kernel.close();
  });

  it("C09-08 denies when a required policy module times out", async () => {
    const { kernel, dir, runId } = await createTestKernel({
      modules: [
        policyModule(
          "test.slow",
          () => new Promise(() => undefined),
          { limits: { decisionTimeoutMs: 40, maxConcurrentDecisions: 2 } },
        ),
      ],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(proposal.state).toBe("denied");
    expect(proposal.decisions[0]?.decision).toMatchObject({
      kind: "failure",
      code: "E_TIMEOUT",
    });
    await kernel.close();
  });

  it("C09-03 fails activation and denies when a required capability is missing", async () => {
    const { kernel, dir, runId } = await createTestKernel({
      modules: [
        policyModule("test.needs-peer", async () => ({ kind: "allow" }), {
          permissions: {
            required: [{ capability: "peer.connect", scope: "paired-peer" }],
            optional: [],
          },
        }),
      ],
    });
    const record = kernel.store.getExtension("test.needs-peer");
    expect(record?.state).toBe("failed");
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(proposal.state).toBe("denied");
    await kernel.close();
  });

  it("C09-06 refuses an observation module that claims policy", async () => {
    const { kernel } = await createTestKernel({ modules: [] });
    const manifest = policyManifest("test.observation", {
      classification: "observation",
    });
    expect(() =>
      kernel.registerModule({
        manifest,
        async init() {},
        async handle() {
          return { kind: "deny", reason: "observation cannot veto" };
        },
        async shutdown() {},
      }),
    ).toThrow(KernelError);
    await kernel.close();
  });

  it("C09-05 evaluates policy modules in deterministic order", async () => {
    const order: string[] = [];
    const { kernel, dir, runId } = await createTestKernel({
      modules: [
        policyModule(
          "test.z",
          async () => {
            order.push("z");
            return { kind: "allow" };
          },
          { priority: 20 },
        ),
        policyModule(
          "test.a",
          async () => {
            order.push("a");
            return { kind: "allow" };
          },
          { priority: 10 },
        ),
      ],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(order).toEqual(["a", "z"]);
    expect(proposal.decisions.map((d) => d.extensionId)).toEqual([
      "test.a",
      "test.z",
    ]);
    await kernel.close();
  });

  it("C09-10 keeps a pending obligation across restart and does not duplicate the effect", async () => {
    const first = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const source = await makeArtifacts(first.dir, { "a.txt": "x" });
    const proposal = await first.kernel.proposeMilestone({
      runId: first.runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    const taskId = proposal.obligations[0]!.taskId!;
    await first.kernel.close();

    let review!: import("./helpers.js").FakeReviewPort;
    const reopened = Kernel.open({
      kernelId: "worker-1",
      stateDir: first.dir,
      review: {
        requestReview: (request) => review.requestReview(request),
        verifyResult: (signed) => review.verifyResult(signed),
      },
      workerSpiffeId: "spiffe://self.local/kernel/worker-1",
    });
    const { FakeReviewPort } = await import("./helpers.js");
    review = new FakeReviewPort(reopened.store);
    await review.addReviewer({ peerId: "reviewer-1" });

    const signed = await review.sign({
      taskId,
      runId: first.runId,
      milestoneId: "m1",
      snapshotDigest: proposal.snapshotDigest,
      attempt: proposal.attempt,
    });
    const submission = await reopened.submitReview(signed);
    expect(submission.state).toBe("approved");
    const advanced = await reopened.advance(first.runId, "m1");
    expect(advanced.advanced).toBe(true);
    const again = await reopened.advance(first.runId, "m1");
    expect(again.alreadyApplied).toBe(true);
    await reopened.close();
  });

  it("C09-11 keeps a dispatch_failed obligation retryable on the same task id and clears lastError only on an accepted dispatch", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const acceptReview = review.requestReview.bind(review);
    let reviewerOffline = true;
    review.requestReview = async (request) => {
      if (reviewerOffline) throw new Error("reviewer endpoint offline");
      return acceptReview(request);
    };
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-retry",
      sourceDir: source,
    });
    const obligation = proposal.obligations[0]!;
    expect(obligation.state).toBe("dispatch_failed");
    expect(obligation.taskId).toBeTruthy();
    expect(obligation.lastError).toContain("reviewer endpoint offline");
    await expect(kernel.advance(runId, "m-retry")).rejects.toMatchObject({
      code: "E_DENIED",
    });

    // Retrying against an offline reviewer re-records the failure on the same
    // durable task id and still does not advance the milestone.
    const retried = await kernel.retryDispatch(runId, "m-retry");
    const failedAgain = retried.find((item) => item.id === obligation.id)!;
    expect(failedAgain.state).toBe("dispatch_failed");
    expect(failedAgain.taskId).toBe(obligation.taskId);
    expect(failedAgain.lastError).toContain("reviewer endpoint offline");
    await expect(kernel.advance(runId, "m-retry")).rejects.toMatchObject({
      code: "E_DENIED",
    });

    // The recovered reviewer accepts the retry: dispatch succeeds on the same
    // task id and only that accepted dispatch clears the superseded failure.
    reviewerOffline = false;
    const recovered = await kernel.retryDispatch(runId, "m-retry");
    const dispatched = recovered.find((item) => item.id === obligation.id)!;
    expect(dispatched.state).toBe("dispatched");
    expect(dispatched.taskId).toBe(obligation.taskId);
    expect(dispatched.lastError).toBeUndefined();
    await kernel.close();
  });

  it("C09-11 preserves the dispatch failure reason when a superseded attempt expires", async () => {
    const { kernel, dir, runId, review } = await createTestKernel({
      modules: [policyModule("test.review", async () => deferDecision)],
    });
    const acceptReview = review.requestReview.bind(review);
    review.requestReview = async (request) => {
      if (request.attempt === 1) throw new Error("reviewer endpoint offline");
      return acceptReview(request);
    };
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const firstAttempt = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-expire",
      sourceDir: source,
    });
    const failed = firstAttempt.obligations[0]!;
    expect(failed.state).toBe("dispatch_failed");
    expect(failed.lastError).toContain("reviewer endpoint offline");

    const secondAttempt = await kernel.proposeMilestone({
      runId,
      milestoneId: "m-expire",
      sourceDir: source,
    });
    expect(secondAttempt.attempt).toBe(2);
    const superseded = kernel.store.getObligation(failed.id)!;
    expect(superseded.state).toBe("expired");
    // The unrelated `expired` transition must not silently wipe the diagnostic
    // that explains why the first attempt never reached the reviewer.
    expect(superseded.lastError).toContain("reviewer endpoint offline");
    await kernel.close();
  });

  it("C09-09 does not allow a cancelled run to advance", async () => {
    const { kernel, dir, runId } = await createTestKernel({
      modules: [policyModule("test.allow", async () => ({ kind: "allow" }))],
    });
    const source = await makeArtifacts(dir, { "a.txt": "x" });
    const proposal = await kernel.proposeMilestone({
      runId,
      milestoneId: "m1",
      sourceDir: source,
    });
    expect(proposal.state).toBe("approved");
    kernel.cancelRun(runId, "test cancellation");
    await expect(kernel.advance(runId, "m1")).rejects.toMatchObject({
      code: "E_DENIED",
    });
    await kernel.close();
  });
});

describe("foreign Pi adapter", () => {
  it("C09-06 preserves a pre-execution veto: the effect never occurs", async () => {
    const executor = vi.fn(async () => ({
      actionId: "a1",
      status: "succeeded" as const,
    }));
    const { kernel, runId } = await createTestKernel({
      modules: [createPiAdapter()],
    });
    const outcome = await kernel.executeTool({
      runId,
      action: {
        actionId: "a1",
        kind: "shell",
        payload: { command: "rm -rf /tmp/x" },
      },
    });
    expect(outcome.status).toBe("denied");
    expect(executor).not.toHaveBeenCalled();
    const effects = kernel
      .events(runId)
      .filter((event) => event.type === "tool.effect");
    expect(effects).toHaveLength(0);
    await kernel.close();
  });

  it("C09-02 runs an allowed tool effect exactly once through the bounded adapter", async () => {
    const { kernel, runId } = await createTestKernel({
      modules: [createPiAdapter()],
    });
    const action = {
      actionId: "a2",
      kind: "shell" as const,
      payload: { command: "echo hello" },
    };
    const first = await kernel.executeTool({ runId, action });
    expect(first.status).toBe("succeeded");
    const second = await kernel.executeTool({ runId, action });
    expect(second.alreadyApplied).toBe(true);
    const effects = kernel
      .events(runId)
      .filter((event) => event.type === "tool.effect");
    expect(effects).toHaveLength(1);
    await kernel.close();
  });

  it("C09-04 rejects unsupported Pi hooks at activation", async () => {
    const { kernel } = await createTestKernel({
      modules: [
        createPiAdapter({
          activate: activateUnsupportedPi,
          pinnedRevision: UNSUPPORTED_PI_REVISION,
          artifactDigest:
            "sha256:3e9589ca13b13bda8f6e0b3ce4963718b1b530e0208d74102004298d894aec1e",
        }),
      ],
    });
    const record = kernel.store.getExtension("org.self.pi-bounded-adapter");
    expect(record?.state).toBe("failed");
    expect(record?.lastError).toContain("not supported");
    await kernel.close();
  });

  it("C09-15 denies malformed hook results and oversized action payloads", async () => {
    const { kernel, runId } = await createTestKernel({
      modules: [
        createPiAdapter({
          maxActionBytes: 32,
          pinnedRevision: "pi-conformance-fixture@malformed-result",
          artifactDigest: `sha256:${"0".repeat(64)}`,
          activate: (pi) => {
            pi.on("tool:before", () => ({ block: "yes" }));
          },
        }),
      ],
    });
    const malformed = await kernel.executeTool({
      runId,
      action: { actionId: "a3", kind: "shell", payload: { command: "x" } },
    });
    expect(malformed.status).toBe("denied");
    const oversized = await kernel.executeTool({
      runId,
      action: {
        actionId: "a4",
        kind: "shell",
        payload: { command: "x".repeat(200) },
      },
    });
    expect(oversized.status).toBe("denied");
    await kernel.close();
  });
});
