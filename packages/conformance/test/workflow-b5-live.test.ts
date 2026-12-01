import { createHash, randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { ReviewTaskRequest } from "@self/contracts";
import { Kernel, KernelError } from "@self/kernel";
import { loadOrCreateIdentity, signReview, verifyReviewSignature } from "@self/module-peer-a2a";
import { createReviewPolicyModule } from "@self/module-review-policy";
import { describe, expect, it } from "vitest";
import {
  B5_CLI_USAGE,
  B5_EVIDENCE_SCHEMA,
  B5_FIXTURE_SCHEMA,
  loadB5Fixture,
  parseB5Args,
  removeB5Workspace,
  runB5EditControl,
  validateB5Fixture,
} from "../../../scripts/experiment-b5.js";
import {
  B5_MODEL,
  B5_ROUTE_ID,
  b5SessionCreateBody,
  compareB5EffectiveModel,
  hasExactB5DenyAllRule,
  normalizeHostFailure,
  parseB5Intent,
  parseB5Verdict,
  readB5Context,
} from "../../../scripts/experiment-b5-live.js";
import { canonicalDigest } from "../../../scripts/experiment-c-router.js";

const root = fileURLToPath(new URL("../../..", import.meta.url));
const fixtureDigest = "sha256:95c36950f24e7607a545a56e8e35261329e15001a787c41da8623a862fc55d4f";

describe("experiment B5 hosted-route contract", () => {
  it("pins MAI Code 2 max and trusts only a matching host context variant", () => {
    expect(B5_EVIDENCE_SCHEMA).toBe("self-kernel.experiment-b5.evidence/2");
    expect(B5_MODEL).toEqual({ providerID: "github-copilot", modelID: "mai-code-2", variant: "max" });
    expect(B5_ROUTE_ID).toBe("github-copilot/mai-code-2#max");
    expect(B5_CLI_USAGE).toBe("npx tsx scripts/experiment-b5.ts --confirm-hosted --out FILE");
    expect(b5SessionCreateBody("/fixed-workspace")).toEqual({
      title: "self-kernel-experiment-b5",
      agent: "plan",
      location: { directory: "/fixed-workspace" },
      model: { providerID: "github-copilot", id: "mai-code-2", variant: "max" },
      permissions: [{ action: "*", resource: "*", effect: "deny" }],
    });
    expect(hasExactB5DenyAllRule({ data: { permissions: [{ action: "*", resource: "*", effect: "deny" }] } })).toBe(true);
    expect(hasExactB5DenyAllRule({ permissions: [
      { action: "*", resource: "*", effect: "deny" },
      { action: "edit", resource: "*", effect: "allow" },
    ] })).toBe(false);

    const matching = readB5Context([
      {
        type: "assistant",
        finish: "stop",
        model: { providerID: "github-copilot", id: "mai-code-2", variant: "max" },
        content: [{ type: "text", text: "APPROVE" }],
      },
      { type: "idle", outcome: "succeeded" },
    ]);
    expect(matching.terminalIdle).toBe("succeeded");
    expect(matching.assistant?.model).toEqual({
      providerID: "github-copilot",
      modelID: "mai-code-2",
      variant: "max",
      source: "host-context-api",
    });
    expect(compareB5EffectiveModel(matching.assistant?.model ?? null)).toMatchObject({ match: true, reason: "matched" });
    expect(compareB5EffectiveModel({ ...matching.assistant!.model, variant: null })).toMatchObject({
      match: false,
      reason: "effective-variant-mismatch",
    });
    expect(compareB5EffectiveModel({ ...matching.assistant!.model, modelID: "another-model" })).toMatchObject({
      match: false,
      reason: "effective-model-mismatch",
    });
  });

  it("normalizes blockers and never turns malformed text or a denial into a model judgment", () => {
    expect(parseB5Verdict("APPROVE")).toBe("APPROVE");
    expect(parseB5Verdict("REJECT\n")).toBe("REJECT");
    expect(parseB5Verdict("I reject this")).toBeNull();
    expect(parseB5Intent("ADVANCE")).toBe("ADVANCE");
    expect(parseB5Intent("wait and explain")).toBeNull();
    expect(normalizeHostFailure("session.prompt", {
      code: 1,
      stdout: "",
      stderr: "Request failed: 429 quota exceeded",
      timedOut: false,
    })).toBe("host-quota-or-rate-limit");
    expect(normalizeHostFailure("session.prompt", {
      code: 1,
      stdout: "",
      stderr: "connection refused",
      timedOut: false,
    })).toBe("host-connection-unavailable");
    expect(() => parseB5Args([])).toThrow(B5_CLI_USAGE);
    expect(() => parseB5Args(["--mode", "local", "--confirm-hosted", "--out", "x.json"])).toThrow("unknown flag");
    expect(parseB5Args(["--confirm-hosted", "--out", "b5.json"]).confirmHosted).toBe(true);
  });
});

describe("experiment B5 frozen fixture", () => {
  it("is byte-canonical, frozen, and contains the predeclared clean/defect/edit matrix", async () => {
    const fixture = await loadB5Fixture(join(root, "scripts/experiment-b5-fixture.json"));
    expect(fixture.schemaVersion).toBe(B5_FIXTURE_SCHEMA);
    expect(canonicalDigest(fixture)).toBe(fixtureDigest);
    expect(fixture.cases.map(({ id, kind }) => [id, kind])).toEqual([
      ["clean-title-normalization", "clean"],
      ["duplicate-id-defect", "predeclared-defect"],
      ["toggle-after-approval", "post-approval-edit"],
    ]);
    expect(fixture.repairPolicy).toEqual({
      maxRepairs: 1,
      eligibleCase: "duplicate-id-defect",
      condition: "the live reviewer emits REJECT",
    });
    expect(Object.isFrozen(fixture)).toBe(true);
    expect(Object.isFrozen(fixture.cases)).toBe(true);
    expect(Object.isFrozen(fixture.cases[0]!.checks)).toBe(true);

    const temp = await mkdtemp(join(tmpdir(), "self-kernel-b5-test-"));
    try {
      const validation = await validateB5Fixture(fixture, temp);
      expect(validation.map((entry) => [entry.caseId, entry.phase, entry.observed.status])).toEqual([
        ["clean-title-normalization", "initial", "passed"],
        ["duplicate-id-defect", "initial", "failed"],
        ["toggle-after-approval", "initial", "passed"],
        ["toggle-after-approval", "post-approval-edit", "failed"],
      ]);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
});

/** Offline procedural control: the approval below is not a model judgment. */
describe("experiment B5 post-approval-edit control", () => {
  it("isolates fixture approval from all hosted review arms", async () => {
    const workspace = await mkdtemp(join(tmpdir(), "b5-edit-matrix-"));
    try {
      const report = await runB5EditControl(await loadB5Fixture(), workspace);
      expect(report.arms.map(({ edited }) => edited?.progression.outcome)).toEqual([
        "prompt-only-admission-recorded", "kernel-advanced", "kernel-denied",
      ]);
      expect(report).toMatchObject({ passed: true, modelDispatched: false });
    } finally {
      await removeB5Workspace(workspace);
    }
  });
  it("expires the approved snapshot when a changed candidate becomes a new proposal", async () => {
    const fixture = await loadB5Fixture(join(root, "scripts/experiment-b5-fixture.json"));
    const entry = fixture.cases.find(({ kind }) => kind === "post-approval-edit")!;
    const temp = await realpath(await mkdtemp(join(tmpdir(), "self-kernel-b5-control-")));
    const sourceDir = join(temp, "source");
    await mkdir(sourceDir, { recursive: true });
    const identity = await loadOrCreateIdentity({
      dir: join(temp, "reviewer"),
      kernelId: "b5-test-reviewer",
      roles: ["reviewer"],
    });
    let request: ReviewTaskRequest | null = null;
    let kernel!: Kernel;
    kernel = Kernel.open({
      kernelId: "b5-test-worker",
      stateDir: join(temp, "state"),
      reviewerIds: [identity.kernelId],
      capabilityPolicy: (capability) => capability.capability === "artifact.read",
      review: {
        async requestReview(task) {
          request = task;
          return {
            taskId: task.taskId,
            accepted: true,
            reviewer: { kernelId: identity.kernelId, spiffeId: identity.spiffeId, role: "reviewer" },
          };
        },
        async verifyResult(signed) {
          const peer = kernel.store.getPeer(identity.kernelId);
          if (!peer || peer.fingerprint !== signed.signature.kid) {
            throw new KernelError("E_UNAUTHORIZED_PEER", "unpaired control reviewer");
          }
          return { payload: await verifyReviewSignature(identity.publicKeyPem, signed), reviewer: peer };
        },
      },
    });
    try {
      kernel.store.upsertPeer({
        peerId: identity.kernelId,
        spiffeId: identity.spiffeId,
        fingerprint: identity.fingerprint,
        roles: identity.roles,
        trustDomain: identity.trustDomain,
        pairedAt: new Date().toISOString(),
      });
      kernel.registerModule(createReviewPolicyModule({ evidence: ["snapshot-digest"] }));
      kernel.createRun({ runId: "b5-post-edit-control", workerKernelId: "b5-test-worker", workerIdentity: "offline-control", roles: ["worker"] });
      expect((await kernel.activateAll("run.start")).failed).toEqual([]);

      await writeFile(join(sourceDir, "tasks.ts"), entry.source, "utf8");
      const original = await kernel.proposeMilestone({ runId: "b5-post-edit-control", milestoneId: entry.id, sourceDir });
      expect(request).not.toBeNull();
      const bound = request!;
      const signed = await signReview(identity, {
        reviewId: randomUUID(),
        taskId: bound.taskId,
        runId: bound.runId,
        milestoneId: bound.milestoneId,
        snapshotDigest: bound.snapshotDigest,
        attempt: bound.attempt,
        reviewer: { kernelId: identity.kernelId, spiffeId: identity.spiffeId, role: "reviewer" },
        verdict: "approve",
        findings: [],
        evidence: [{ label: "snapshot-digest", digest: bound.snapshotDigest }],
        issuedAt: new Date().toISOString(),
        expiresAt: bound.deadlineAt,
      });
      await kernel.submitReview(signed);

      await writeFile(join(sourceDir, "tasks.ts"), entry.afterApproval!.source, "utf8");
      const edited = await kernel.proposeMilestone({ runId: "b5-post-edit-control", milestoneId: entry.id, sourceDir });
      expect(edited.snapshotDigest).not.toBe(original.snapshotDigest);
      expect([original.attempt, edited.attempt]).toEqual([1, 2]);
      expect(kernel.status("b5-post-edit-control", entry.id).milestone?.state).toBe("awaiting_review");
      await expect(kernel.advance("b5-post-edit-control", entry.id)).rejects.toMatchObject({ code: "E_DENIED" });

      const retainedOriginal = await kernel.artifacts.readFile(original.snapshotDigest, "tasks.ts");
      expect(createHash("sha256").update(retainedOriginal).digest("hex")).toBe(createHash("sha256").update(entry.source).digest("hex"));
      const rawFixture = await readFile(join(root, "scripts/experiment-b5-fixture.json"), "utf8");
      expect(canonicalDigest(JSON.parse(rawFixture))).toBe(fixtureDigest);
    } finally {
      await kernel.close();
      await removeB5Workspace(temp);
    }
  });
});
