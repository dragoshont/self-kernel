/**
 * COMPARISON ONLY. Never imported by host.ts, verifier.ts or review-policy.ts.
 * Uses the exported Kernel facade and exported types, not .gate/.host/.store,
 * source internals, SQL inspection, the reference verifier or a kernel sidecar.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { Kernel, type ReviewPort } from "@self/kernel";
import { createReviewPolicyModule } from "@self/module-review-policy";
import { type ReviewTaskRequest } from "@self/contracts";
import { FIXTURE_POLICY, FIXTURE_WORKER } from "./fixtures.js";
import { type DriverFactory, type DriverStatus } from "./scenarios.js";

export const openReferenceDriver: DriverFactory = async (options) => {
  const requests = new Map<string, ReviewTaskRequest>();
  const review: ReviewPort = {
    requestReview: async (request) => {
      requests.set(request.taskId, structuredClone(request));
      return {
        taskId: request.taskId, accepted: true,
        reviewer: { kernelId: options.reviewer.identity.kernelId, spiffeId: options.reviewer.identity.spiffeId, role: "reviewer" },
      };
    },
    verifyResult: async (signed) => {
      const signer = options.reviewer.verifier.verify(signed);
      return {
        payload: signed.payload,
        reviewer: {
          peerId: signer.kernelId, spiffeId: signer.spiffeId, fingerprint: signer.keyId,
          roles: signer.roles, trustDomain: signer.trustDomain, pairedAt: new Date().toISOString(),
        },
      };
    },
  };
  const open = () => {
    const kernel = Kernel.open({
      kernelId: FIXTURE_WORKER.kernelId, stateDir: join(options.directory, "kernel"), review,
      reviewerIds: [options.reviewer.identity.kernelId], trustDomain: "independent.test",
      workerSpiffeId: FIXTURE_WORKER.identity,
      capabilityPolicy: (request) => options.grantArtifactRead !== false && request.capability === "artifact.read" && request.scope === "current-run",
    });
    if (options.pairReviewer !== false) {
      const { kernelId: peerId, spiffeId, keyId: fingerprint, roles, trustDomain } = options.reviewer.identity;
      kernel.pairReviewer({ peerId, spiffeId, fingerprint, roles, trustDomain });
    }
    kernel.registerModule(createReviewPolicyModule(FIXTURE_POLICY));
    return kernel;
  };
  let kernel = open();
  const restoreRun = () => kernel.createRun({ runId: options.runId, workerKernelId: FIXTURE_WORKER.kernelId, workerIdentity: FIXTURE_WORKER.identity, roles: FIXTURE_WORKER.roles });
  restoreRun();
  let sourceNumber = 0;
  const status = (): DriverStatus => {
    const current = kernel.status(options.runId, options.milestoneId);
    const taskId = current.obligations.find((obligation) => obligation.attempt === current.milestone?.attempt)?.taskId;
    return {
      state: current.milestone?.state ?? "empty", attempt: current.milestone?.attempt ?? 0,
      snapshotDigest: current.milestone?.snapshotDigest ?? "", task: taskId ? requests.get(taskId) : undefined,
      counts: { commits: kernel.events(options.runId).filter((event) => event.type === "milestone.advanced").length, catalogPublications: null },
    };
  };
  return {
    effectKind: "reference-durable-milestone-transition-NOT-release-catalog",
    propose: async (files) => {
      const sourceDir = join(options.directory, `source-${++sourceNumber}`);
      await mkdir(sourceDir, { recursive: true });
      for (const file of files) {
        const path = join(sourceDir, file.path);
        await mkdir(dirname(path), { recursive: true });
        await writeFile(path, file.bytes);
      }
      await kernel.proposeMilestone({ runId: options.runId, milestoneId: options.milestoneId, sourceDir });
      return status();
    },
    status,
    submit: async (signed) => { await kernel.submitReview(signed); return status(); },
    // The facade takes run/operation, not an explicit expected digest/attempt.
    // The scenario always uses the CURRENT binding; no parity for this API shape is claimed.
    publish: async () => kernel.advance(options.runId, options.milestoneId),
    restart: async () => { await kernel.close(); kernel = open(); restoreRun(); },
    close: () => kernel.close(),
    publications: () => null,
  };
};
