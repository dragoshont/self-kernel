/**
 * Service-engine unit tests.
 *
 * Everything here is local and in-memory: ephemeral P-256 reviewer keys are
 * generated per test, never written to disk, and no provider/model call is made.
 * Positive claims are only made from durable state read back independently
 * through a read-only SQLite connection on the run's own kernel.db.
 */
import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  randomUUID,
  sign as signBytes,
} from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { afterAll, describe, expect, it } from "vitest";
import { canonicalJson, sha256Hex, type ReviewTaskRequest } from "@self/contracts";
import { KernelService } from "../src/service.js";
import {
  MAX_BUNDLE_BYTES,
  MAX_FILES,
  SERVICE_PROTOCOL,
  TOOL_NAMES,
  WORKER_ID,
  WORKER_PRINCIPAL,
  ServiceError,
  type PublicReviewerPin,
} from "../src/protocol.js";

const SANDBOX = join(process.env["TMPDIR"] ?? tmpdir(), "opencode");
mkdirSync(SANDBOX, { recursive: true, mode: 0o700 });
const created: string[] = [];

interface Reviewer {
  pin: PublicReviewerPin;
  privatePem: string;
  fingerprint: string;
}

function sandbox(label: string): string {
  const dir = mkdtempSync(join(SANDBOX, `kernel-service-${label}-`));
  chmodSync(dir, 0o700);
  created.push(dir);
  return dir;
}

/** A reviewer triple whose public half is the only thing the service ever sees. */
function reviewer(kernelId = "reviewer-1"): Reviewer {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  return {
    pin: {
      kernelId,
      spiffeId: `spiffe://self.local/kernel/${kernelId}`,
      roles: ["reviewer"],
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    },
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    fingerprint: createHash("sha256").update(spki).digest("hex"),
  };
}

function base64url(value: Buffer): string {
  return value.toString("base64url");
}

/** The restricted external signer: canonical ES256 JWS over the canonical payload. */
function signReview(
  key: Reviewer,
  payload: Record<string, unknown>,
  overrides: { kid?: string; privatePem?: string } = {},
): Record<string, unknown> {
  const kid = overrides.kid ?? key.fingerprint;
  const header = base64url(Buffer.from(canonicalJson({ alg: "ES256", kid }), "utf8"));
  const body = base64url(Buffer.from(canonicalJson(payload), "utf8"));
  const signature = signBytes("sha256", Buffer.from(`${header}.${body}`, "utf8"), {
    key: createPrivateKey(overrides.privatePem ?? key.privatePem),
    dsaEncoding: "ieee-p1363",
  });
  return {
    payload,
    signature: { alg: "ES256", kid, jws: `${header}.${body}.${base64url(signature)}` },
  };
}

/** An approval addressed to an actual dispatched review task. */
function approvalPayload(
  task: Pick<ReviewTaskRequest, "taskId" | "runId" | "milestoneId" | "snapshotDigest" | "attempt" | "evidence">,
  key: Reviewer,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    reviewId: randomUUID(),
    taskId: task.taskId,
    runId: task.runId,
    milestoneId: task.milestoneId,
    snapshotDigest: task.snapshotDigest,
    attempt: task.attempt,
    reviewer: { kernelId: key.pin.kernelId, spiffeId: key.pin.spiffeId, role: "reviewer" },
    verdict: "approve",
    findings: [],
    evidence: task.evidence.map((label) => ({
      label,
      digest: label === "snapshot-digest" ? task.snapshotDigest : sha256Hex(`test-trace:${task.taskId}`),
    })),
    issuedAt: new Date(Date.now() - 1_000).toISOString(),
    expiresAt: new Date(Date.now() + 240_000).toISOString(),
    ...overrides,
  };
}

function approvalFor(
  task: ReviewTaskRequest,
  key: Reviewer,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return signReview(key, approvalPayload(task, key, overrides));
}

function taskOf(response: Record<string, unknown>): ReviewTaskRequest {
  const task = response["task"];
  if (!task || typeof task !== "object") throw new Error("the service returned no review task");
  return task as ReviewTaskRequest;
}

/** Independent durable audit: read-only SQLite on the run's own kernel database. */
function audit(stateDir: string, runId: string): {
  advancedTransitions: number;
  approvals: number;
  consumedApprovals: number;
  milestoneState: string | undefined;
  runStatus: string | undefined;
} {
  const db = new DatabaseSync(join(stateDir, "runs", runId, "kernel.db"), { readOnly: true });
  try {
    const scalar = (sql: string): number => {
      const row = db.prepare(sql).get() as Record<string, unknown> | undefined;
      return Number(Object.values(row ?? {})[0] ?? 0);
    };
    const milestone = db
      .prepare("SELECT state FROM milestones WHERE milestone_id = 'release'")
      .get() as Record<string, unknown> | undefined;
    const run = db.prepare("SELECT status FROM runs WHERE run_id = ?").get(runId) as
      | Record<string, unknown>
      | undefined;
    return {
      advancedTransitions: scalar("SELECT COUNT(*) FROM transitions WHERE to_state = 'advanced'"),
      approvals: scalar("SELECT COUNT(*) FROM approvals"),
      consumedApprovals: scalar("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL"),
      milestoneState: milestone ? String(milestone["state"]) : undefined,
      runStatus: run ? String(run["status"]) : undefined,
    };
  } finally {
    db.close();
  }
}

async function failsWith(code: string, work: Promise<unknown>): Promise<string> {
  try {
    await work;
  } catch (error) {
    const serviceError = error as ServiceError;
    expect(serviceError.code, `${String(serviceError.code)}: ${String(serviceError.message)}`).toBe(code);
    return String(serviceError.message);
  }
  throw new Error(`expected a rejection with code ${code}`);
}

function handshakeArgs(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    serviceProtocol: SERVICE_PROTOCOL,
    nonce: `nonce-${randomUUID()}`,
    requiredProfiles: ["C1", "C2"],
    ...overrides,
  };
}

function bundleOf(files: Record<string, string>): Array<{ path: string; content: string }> {
  return Object.entries(files).map(([path, content]) => ({ path, content }));
}

async function startRun(service: KernelService): Promise<string> {
  const started = await service.invoke("self_kernel_start_run", {});
  expect(started["status"]).toBe("active");
  expect(started["milestoneId"]).toBe("release");
  expect(started["worker"]).toEqual({ kernelId: WORKER_ID, identity: WORKER_PRINCIPAL, roles: ["worker"] });
  return String(started["runId"]);
}

async function prepareRun(
  service: KernelService,
  runId: string,
  files: Record<string, string> = { "candidate.txt": "candidate v1\n" },
): Promise<Record<string, unknown>> {
  return service.invoke("self_kernel_prepare", { runId, files: bundleOf(files) });
}

async function approve(
  service: KernelService,
  runId: string,
  task: ReviewTaskRequest,
  key: Reviewer,
): Promise<Record<string, unknown>> {
  return service.invoke("self_kernel_submit_review", { runId, review: approvalFor(task, key) });
}

afterAll(() => {
  for (const dir of created.splice(0)) {
    try {
      if (!existsSync(dir) || lstatSync(dir).isSymbolicLink()) continue;
      relaxOwnedTree(dir);
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // A leftover private sandbox never changes a test result.
    }
  }
});

/** Service-owned trees only: never follow a symlink, chmod only what we own. */
function relaxOwnedTree(dir: string): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      try {
        chmodSync(path, 0o700);
      } catch {
        // ignore
      }
      relaxOwnedTree(path);
    } else if (entry.isFile()) {
      try {
        chmodSync(path, 0o600);
      } catch {
        // ignore
      }
    }
  }
}

describe("handshake", () => {
  it("agrees on protocol, profiles and nonce with exactly the contract fields", async () => {
    const service = await KernelService.open({ stateDir: sandbox("handshake") });
    try {
      const nonce = `nonce-${randomUUID()}`;
      const result = (await service.invoke("self_kernel_handshake", {
        serviceProtocol: SERVICE_PROTOCOL,
        nonce,
        requiredProfiles: ["C1"],
      })) as Record<string, unknown>;
      expect(Object.keys(result).sort()).toEqual([
        "effectBoundary",
        "instanceId",
        "kernelApiVersion",
        "nonce",
        "profiles",
        "reviewerConfigured",
        "serverId",
        "serviceProtocol",
        "tools",
        "trustClass",
      ]);
      expect(result).toMatchObject({
        serviceProtocol: SERVICE_PROTOCOL,
        nonce,
        serverId: service.serverId,
        instanceId: service.instanceId,
        profiles: ["C1", "C2"],
        tools: TOOL_NAMES,
        reviewerConfigured: false,
        effectBoundary: "milestone.advance",
        trustClass: "trusted-native",
      });
      expect(String(result["serverId"])).toMatch(/^[0-9a-f-]{36}$/u);
      const defaulted = (await service.invoke("self_kernel_handshake", {
        serviceProtocol: SERVICE_PROTOCOL,
        nonce,
      })) as Record<string, unknown>;
      expect(defaulted["profiles"]).toEqual(["C1", "C2"]);
    } finally {
      await service.close();
    }
  });

  it("refuses a foreign protocol, a C3 profile and an unknown profile", async () => {
    const service = await KernelService.open({ stateDir: sandbox("handshake-negative") });
    try {
      await failsWith(
        "E_UNSUPPORTED_CONTRACT",
        service.invoke("self_kernel_handshake", handshakeArgs({ serviceProtocol: "self.kernel.service/2" })),
      );
      await failsWith(
        "E_UNSUPPORTED_CONTRACT",
        service.invoke("self_kernel_handshake", handshakeArgs({ requiredProfiles: ["C1", "C3"] })),
      );
      await failsWith(
        "E_UNSUPPORTED_CONTRACT",
        service.invoke("self_kernel_handshake", handshakeArgs({ requiredProfiles: ["C9"] })),
      );
      await failsWith(
        "E_INVALID_ARGS",
        service.invoke("self_kernel_handshake", { serviceProtocol: SERVICE_PROTOCOL, nonce: "short" }),
      );
      await failsWith("E_UNSUPPORTED_SEMANTICS", service.invoke("self_kernel_pair" as never, {}));
    } finally {
      await service.close();
    }
  });

  it("reports a configured reviewer without promising attestation", async () => {
    const key = reviewer();
    const service = await KernelService.open({ stateDir: sandbox("handshake-pin"), reviewerPin: key.pin });
    try {
      const result = (await service.invoke("self_kernel_handshake", handshakeArgs())) as Record<string, unknown>;
      expect(result["reviewerConfigured"]).toBe(true);
    } finally {
      await service.close();
    }
  });
});

describe("credentials", () => {
  it("keeps worker and admin bearer authority separate and file-bound", async () => {
    const stateDir = sandbox("tokens");
    const service = await KernelService.open({ stateDir });
    try {
      expect(service.workerTokenFile).toBe(join(stateDir, "worker.token"));
      expect(service.adminTokenFile).toBe(join(stateDir, "admin.token"));
      expect(lstatSync(stateDir).mode & 0o777).toBe(0o700);
      expect(lstatSync(service.workerTokenFile).mode & 0o777).toBe(0o600);
      expect(lstatSync(service.adminTokenFile).mode & 0o777).toBe(0o600);
      const worker = readFileSync(service.workerTokenFile, "utf8").trim();
      const admin = readFileSync(service.adminTokenFile, "utf8").trim();
      expect(worker).toMatch(/^[0-9a-f]{64}$/u);
      expect(admin).toMatch(/^[0-9a-f]{64}$/u);
      expect(worker).not.toBe(admin);

      expect(service.authorize(`Bearer ${worker}`, "worker")).toBe(true);
      expect(service.authorize(`Bearer ${admin}`, "admin")).toBe(true);
      expect(service.authorize(`Bearer ${worker}`, "admin")).toBe(false);
      expect(service.authorize(`Bearer ${admin}`, "worker")).toBe(false);
      const flipped = `${worker[0] === "a" ? "b" : "a"}${worker.slice(1)}`;
      expect(service.authorize(`Bearer ${flipped}`, "worker")).toBe(false);
      expect(service.authorize(`Bearer ${worker.slice(0, 32)}`, "worker")).toBe(false);
      expect(service.authorize(`Bearer ${worker}x`, "worker")).toBe(false);
      expect(service.authorize(`bearer ${worker}`, "worker")).toBe(true);
      expect(service.authorize(`Basic ${worker}`, "worker")).toBe(false);
      expect(service.authorize("Bearer", "worker")).toBe(false);
      expect(service.authorize("Bearer ", "worker")).toBe(false);
      expect(service.authorize(`${worker}`, "worker")).toBe(false);
      expect(service.authorize(undefined, "worker")).toBe(false);
      expect(service.authorize(null, "admin")).toBe(false);
    } finally {
      await service.close();
    }
  });

  it("never returns credential material or private filesystem roots", async () => {
    const key = reviewer();
    const stateDir = sandbox("token-leak");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    try {
      const worker = readFileSync(service.workerTokenFile, "utf8").trim();
      const admin = readFileSync(service.adminTokenFile, "utf8").trim();
      const runId = await startRun(service);
      const prepare = await prepareRun(service, runId);
      expect(prepare["snapshotDigest"]).toMatch(/^[0-9a-f]{64}$/u);
      const responses = [
        await service.invoke("self_kernel_handshake", handshakeArgs()),
        await service.invoke("self_kernel_status", { runId }),
        prepare,
        await service.invoke("self_kernel_start_run", {}),
      ];
      const serialized = JSON.stringify(responses);
      expect(serialized).not.toContain(worker);
      expect(serialized).not.toContain(admin);
      expect(serialized).not.toContain(stateDir);
    } finally {
      await service.close();
    }
  });
});

describe("review-gated commit", () => {
  it("prepares, accepts an externally signed review and commits exactly once", async () => {
    const key = reviewer();
    const stateDir = sandbox("positive");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    let digest = "";
    try {
      runId = await startRun(service);
      expect(existsSync(join(stateDir, "runs", runId, "kernel.db"))).toBe(true);

      const prepare = await prepareRun(service, runId, {
        "candidate.txt": "candidate v1\n",
        "docs/notes.md": "# notes\n",
      });
      const task = taskOf(prepare);
      digest = String(prepare["snapshotDigest"]);
      expect(prepare).toMatchObject({
        runId,
        milestoneId: "release",
        attempt: 1,
        state: "awaiting_review",
        blocked: true,
      });
      expect(digest).toMatch(/^[0-9a-f]{64}$/u);
      expect(task).toMatchObject({
        runId,
        milestoneId: "release",
        attempt: 1,
        evidence: ["snapshot-digest", "test-trace"],
        requestedBy: { spiffeId: WORKER_PRINCIPAL },
      });
      expect(task.taskId).toMatch(/^task_/u);
      expect(JSON.stringify(prepare)).not.toContain(stateDir);
      expect((prepare["files"] as Array<{ path: string }>).map((file) => file.path)).toEqual([
        "candidate.txt",
        "docs/notes.md",
      ]);

      const pending = (await service.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(pending).toMatchObject({ run: { status: "blocked", workerKernelId: WORKER_ID } });
      expect((pending["obligations"] as unknown[]).length).toBe(1);
      expect((pending["approvals"] as unknown[]).length).toBe(0);
      expect(pending["task"]).toBeDefined();

      const submitted = await approve(service, runId, task, key);
      expect(submitted).toMatchObject({
        accepted: true,
        state: "approved",
        obligationState: "satisfied",
        approvals: 1,
        required: 1,
        reviewerId: key.pin.kernelId,
        verdict: "approve",
      });

      await failsWith("E_STALE_APPROVAL", service.invoke("self_kernel_commit", { runId, snapshotDigest: "0".repeat(64), attempt: 1 }));
      await failsWith("E_STALE_APPROVAL", service.invoke("self_kernel_commit", { runId, snapshotDigest: digest, attempt: 2 }));

      const committed = (await service.invoke("self_kernel_commit", { runId, snapshotDigest: digest, attempt: 1 })) as Record<string, unknown>;
      expect(committed).toMatchObject({ runId, advanced: true, state: "advanced", alreadyApplied: false });

      const replay = (await service.invoke("self_kernel_commit", { runId, snapshotDigest: digest, attempt: 1 })) as Record<string, unknown>;
      expect(replay).toMatchObject({ advanced: true, state: "advanced", alreadyApplied: true });
    } finally {
      await service.close();
    }

    const durable = audit(stateDir, runId);
    expect(durable).toMatchObject({
      advancedTransitions: 1,
      approvals: 1,
      consumedApprovals: 1,
      milestoneState: "advanced",
      runStatus: "active",
    });

    const reopened = await KernelService.open({ stateDir, reviewerPin: key.pin });
    try {
      const status = (await reopened.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["milestone"]).toMatchObject({ state: "advanced", attempt: 1, snapshotDigest: digest });
      const replay = (await reopened.invoke("self_kernel_commit", {
        runId,
        snapshotDigest: digest,
        attempt: 1,
      })) as Record<string, unknown>;
      expect(replay).toMatchObject({ advanced: true, alreadyApplied: true });
    } finally {
      await reopened.close();
    }
    expect(audit(stateDir, runId).advancedTransitions).toBe(1);
  });

  it("rejects a wrong signer, a mismatched kid and a tampered payload", async () => {
    const key = reviewer();
    const attacker = reviewer("attacker-1");
    const stateDir = sandbox("signer");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    try {
      runId = await startRun(service);
      const prepare = await prepareRun(service, runId);
      const task = taskOf(prepare);
      const wrongKid = signReview(attacker, approvalPayload(task, attacker), { kid: attacker.fingerprint });
      await failsWith("E_UNAUTHORIZED_PEER", service.invoke("self_kernel_submit_review", { runId, review: wrongKid }));

      // Unpaired private key claiming the pinned kid: signature must not verify.
      const foreignKey = signReview(attacker, approvalPayload(task, key), { kid: key.fingerprint });
      await failsWith("E_UNAUTHORIZED_PEER", service.invoke("self_kernel_submit_review", { runId, review: foreignKey }));

      // Pinned key over a payload that claims a different SPIFFE identity.
      const stolenIdentity = signReview(key, approvalPayload(task, key, {
        reviewer: { kernelId: key.pin.kernelId, spiffeId: "spiffe://other.example/kernel/reviewer-1", role: "reviewer" },
      }));
      await failsWith("E_UNAUTHORIZED_PEER", service.invoke("self_kernel_submit_review", { runId, review: stolenIdentity }));

      const tampered = signReview(key, approvalPayload(task, key));
      (tampered["payload"] as Record<string, unknown>)["verdict"] = "reject";
      await failsWith("E_INVALID_ARGS", service.invoke("self_kernel_submit_review", { runId, review: tampered }));

      await failsWith("E_INVALID_ARGS", service.invoke("self_kernel_submit_review", { runId, review: { payload: {} } }));

      const status = (await service.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["milestone"]).toMatchObject({ state: "awaiting_review" });
      expect((status["approvals"] as unknown[]).length).toBe(0);
      await failsWith(
        "E_DENIED",
        service.invoke("self_kernel_commit", {
          runId,
          snapshotDigest: prepare["snapshotDigest"],
          attempt: 1,
        }),
      );
    } finally {
      await service.close();
    }
    const durable = audit(stateDir, runId);
    expect(durable).toMatchObject({ advancedTransitions: 0, approvals: 0, consumedApprovals: 0 });
  });

  it("fails closed with no reviewer configured", async () => {
    const key = reviewer();
    const stateDir = sandbox("no-reviewer");
    const service = await KernelService.open({ stateDir });
    let runId = "";
    try {
      runId = await startRun(service);
      const prepare = await prepareRun(service, runId);
      expect(prepare).toMatchObject({ state: "awaiting_review", blocked: true });
      expect(prepare["task"]).toBeUndefined();
      expect(prepare["dispatch"]).toMatchObject({ state: "dispatch_failed" });
      const digest = String(prepare["snapshotDigest"]);
      const unsent = signReview(key, approvalPayload({
        taskId: "task_absent",
        runId,
        milestoneId: "release",
        snapshotDigest: digest,
        attempt: 1,
        evidence: ["snapshot-digest", "test-trace"],
      }, key));
      await failsWith(
        "E_NO_REVIEWER",
        service.invoke("self_kernel_submit_review", { runId, review: unsent }),
      );
      await failsWith("E_NO_REVIEWER", service.invoke("self_kernel_commit", { runId, snapshotDigest: digest, attempt: 1 }));
      const handshake = (await service.invoke("self_kernel_handshake", handshakeArgs())) as Record<string, unknown>;
      expect(handshake["reviewerConfigured"]).toBe(false);
    } finally {
      await service.close();
    }
    expect(audit(stateDir, runId)).toMatchObject({ advancedTransitions: 0, approvals: 0 });
  });

  it("invalidates an approval when the artifact is edited and re-prepared", async () => {
    const key = reviewer();
    const service = await KernelService.open({ stateDir: sandbox("stale-edit"), reviewerPin: key.pin });
    try {
      const runId = await startRun(service);
      const first = await prepareRun(service, runId);
      const signedForFirst = approvalFor(taskOf(first), key);
      const second = await prepareRun(service, runId, { "candidate.txt": "candidate v2\n" });
      expect(second).toMatchObject({ attempt: 2, state: "awaiting_review" });
      await failsWith(
        "E_STALE_APPROVAL",
        service.invoke("self_kernel_submit_review", { runId, review: signedForFirst }),
      );
      const approved = await approve(service, runId, taskOf(second), key);
      expect(approved).toMatchObject({ state: "approved" });
      await failsWith(
        "E_STALE_APPROVAL",
        service.invoke("self_kernel_commit", {
          runId,
          snapshotDigest: first["snapshotDigest"],
          attempt: 1,
        }),
      );
      const committed = await service.invoke("self_kernel_commit", {
        runId,
        snapshotDigest: second["snapshotDigest"],
        attempt: 2,
      });
      expect(committed).toMatchObject({ state: "advanced" });
    } finally {
      await service.close();
    }
  });

  it("blocks a cancelled run before any protected transition", async () => {
    const key = reviewer();
    const stateDir = sandbox("cancel");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    try {
      runId = await startRun(service);
      const prepare = await prepareRun(service, runId);
      await approve(service, runId, taskOf(prepare), key);
      const cancelled = (await service.invoke("self_kernel_cancel", {
        runId,
        reason: "operator stopped this attempt",
      })) as Record<string, unknown>;
      expect(cancelled).toMatchObject({ runId, status: "cancelled" });
      await failsWith(
        "E_DENIED",
        service.invoke("self_kernel_commit", {
          runId,
          snapshotDigest: prepare["snapshotDigest"],
          attempt: 1,
        }),
      );
      await failsWith("E_DENIED", prepareRun(service, runId, { "candidate.txt": "again\n" }));
      const status = (await service.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["run"]).toMatchObject({ status: "cancelled" });
    } finally {
      await service.close();
    }
    expect(audit(stateDir, runId)).toMatchObject({ advancedTransitions: 0, consumedApprovals: 0 });
  });
});

describe("revocation", () => {
  it("refuses an approved-but-uncommitted run and stays revoked across restarts", async () => {
    const key = reviewer();
    const stateDir = sandbox("revoke");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    let prepare: Record<string, unknown> = {};
    let signed: Record<string, unknown> = {};
    try {
      runId = await startRun(service);
      prepare = await prepareRun(service, runId);
      signed = approvalFor(taskOf(prepare), key);
      const submitted = await service.invoke("self_kernel_submit_review", { runId, review: signed });
      expect(submitted).toMatchObject({ state: "approved" });

      const revoked = await service.revokeReviewer(key.pin.kernelId);
      expect(revoked).toMatchObject({ reviewerId: key.pin.kernelId, revoked: true });
      expect(String(revoked["fingerprint"])).toBe(key.fingerprint);

      await failsWith("E_UNAUTHORIZED_PEER", service.invoke("self_kernel_submit_review", { runId, review: signed }));
      await failsWith(
        "E_UNAUTHORIZED_PEER",
        service.invoke("self_kernel_commit", {
          runId,
          snapshotDigest: prepare["snapshotDigest"],
          attempt: 1,
        }),
      );
      const handshake = (await service.invoke("self_kernel_handshake", handshakeArgs())) as Record<string, unknown>;
      expect(handshake["reviewerConfigured"]).toBe(false);
      const again = await service.revokeReviewer(key.pin.kernelId);
      expect(again).toMatchObject({ reviewerId: key.pin.kernelId, revoked: true, alreadyRevoked: true });
      await failsWith("E_UNAUTHORIZED_PEER", service.revokeReviewer("never-paired"));
    } finally {
      await service.close();
    }

    // Re-supplying the same public pin must not reactivate the authority.
    await failsWith("E_UNAUTHORIZED_PEER", KernelService.open({ stateDir, reviewerPin: key.pin }));

    const reopened = await KernelService.open({ stateDir });
    try {
      const handshake = (await reopened.invoke("self_kernel_handshake", handshakeArgs())) as Record<string, unknown>;
      expect(handshake["reviewerConfigured"]).toBe(false);
      await failsWith("E_UNAUTHORIZED_PEER", reopened.invoke("self_kernel_submit_review", { runId, review: signed }));
      await failsWith(
        "E_UNAUTHORIZED_PEER",
        reopened.invoke("self_kernel_commit", {
          runId,
          snapshotDigest: prepare["snapshotDigest"],
          attempt: 1,
        }),
      );
    } finally {
      await reopened.close();
    }
    expect(audit(stateDir, runId)).toMatchObject({
      advancedTransitions: 0,
      approvals: 1,
      consumedApprovals: 0,
      milestoneState: "approved",
    });
  });

  it("revokes an old run that is cold on disk, without reviving it later", async () => {
    const key = reviewer();
    const stateDir = sandbox("revoke-cold");
    const first = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    let prepare: Record<string, unknown> = {};
    try {
      runId = await startRun(first);
      prepare = await prepareRun(first, runId);
    } finally {
      await first.close();
    }

    const second = await KernelService.open({ stateDir });
    try {
      const revoked = await second.revokeReviewer(key.pin.kernelId);
      expect(revoked["revoked"]).toBe(true);
      const signed = approvalFor({
        taskId: "task_absent",
        runId,
        milestoneId: "release",
        snapshotDigest: String(prepare["snapshotDigest"]),
        attempt: 1,
        evidence: ["snapshot-digest", "test-trace"],
      } as ReviewTaskRequest, key);
      await failsWith("E_UNAUTHORIZED_PEER", second.invoke("self_kernel_submit_review", { runId, review: signed }));
      await failsWith(
        "E_UNAUTHORIZED_PEER",
        second.invoke("self_kernel_commit", {
          runId,
          snapshotDigest: prepare["snapshotDigest"],
          attempt: 1,
        }),
      );
    } finally {
      await second.close();
    }
    await failsWith("E_UNAUTHORIZED_PEER", KernelService.open({ stateDir, reviewerPin: key.pin }));
    expect(audit(stateDir, runId).advancedTransitions).toBe(0);
  });
});

describe("bundle and run bounds", () => {
  it("refuses unsafe paths, empty and oversized bundles", async () => {
    const key = reviewer();
    const service = await KernelService.open({ stateDir: sandbox("bounds"), reviewerPin: key.pin });
    try {
      const runId = await startRun(service);
      await failsWith("E_INVALID_ARGS", service.invoke("self_kernel_prepare", { runId, files: [] }));
      const unsafe = [
        "../escape.txt",
        "/etc/passwd",
        "a/../b.txt",
        ".hidden/../x",
        "a\\b.txt",
        "a//b.txt",
        "trailing/",
        "./relative.txt",
        "C:\\Windows\\system32",
        "nul\0.txt",
      ];
      for (const path of unsafe) {
        await failsWith("E_UNSAFE_PATH", prepareRun(service, runId, { [path]: "x" }));
      }
      await failsWith(
        "E_UNSAFE_PATH",
        service.invoke("self_kernel_prepare", {
          runId,
          files: [
            { path: "Notes.md", content: "one\n" },
            { path: "notes.md", content: "two\n" },
          ],
        }),
      );
      await failsWith(
        "E_UNSAFE_PATH",
        service.invoke("self_kernel_prepare", {
          runId,
          files: [
            { path: "dir", content: "file\n" },
            { path: "dir/inner.txt", content: "inner\n" },
          ],
        }),
      );
      // The shared schema caps each file first; the byte bound also covers UTF-8
      // content that stays under the character cap but over the byte cap.
      await failsWith(
        "E_INVALID_ARGS",
        prepareRun(service, runId, { "big.txt": "a".repeat(MAX_BUNDLE_BYTES + 1) }),
      );
      await failsWith(
        "E_SIZE",
        prepareRun(service, runId, { "wide.txt": "\u00e9".repeat(100_000) }),
      );
      await failsWith(
        "E_SIZE",
        service.invoke("self_kernel_prepare", {
          runId,
          files: [
            { path: "one.txt", content: "a".repeat(MAX_BUNDLE_BYTES) },
            { path: "two.txt", content: "b" },
          ],
        }),
      );
      const tooMany = Array.from({ length: MAX_FILES + 1 }, (_, index) => ({
        path: `f${index}.txt`,
        content: "x",
      }));
      await failsWith(
        "E_INVALID_ARGS",
        service.invoke("self_kernel_prepare", { runId, files: tooMany }),
      );
      await failsWith(
        "E_INVALID_ARGS",
        service.invoke("self_kernel_prepare", {
          runId,
          files: [{ path: "ok.txt", content: "x" }],
          workerId: "spoofed",
        }),
      );
      await failsWith(
        "E_INVALID_ARGS",
        service.invoke("self_kernel_start_run", { workerId: "spoofed" }),
      );

      const status = (await service.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["milestone"]).toBeNull();
      const prepared = await prepareRun(service, runId);
      expect(prepared).toMatchObject({ attempt: 1, state: "awaiting_review" });
    } finally {
      await service.close();
    }
  });

  it("refuses unknown runs, forged run ids and an aborted invocation", async () => {
    const key = reviewer();
    const stateDir = sandbox("unknown-run");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    try {
      const foreign = randomUUID();
      await failsWith("E_NOT_FOUND", service.invoke("self_kernel_status", { runId: foreign }));
      await failsWith("E_INVALID_ARGS", service.invoke("self_kernel_status", { runId: "../../etc" }));
      await failsWith(
        "E_NOT_FOUND",
        service.invoke("self_kernel_commit", { runId: foreign, snapshotDigest: "0".repeat(64), attempt: 1 }),
      );

      const controller = new AbortController();
      controller.abort("operator walked away");
      await failsWith("E_CANCELLED", service.invoke("self_kernel_start_run", {}, controller.signal));
      expect(existsSync(join(stateDir, "runs"))).toBe(false);

      const aborted = new AbortController();
      aborted.abort("late");
      const runId = await startRun(service);
      await failsWith(
        "E_CANCELLED",
        service.invoke(
          "self_kernel_prepare",
          { runId, files: bundleOf({ "x.txt": "x" }) },
          aborted.signal,
        ),
      );
      const status = (await service.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["milestone"]).toBeNull();
    } finally {
      await service.close();
    }
  });

  it("keeps one durable kernel session per run", async () => {
    const key = reviewer();
    const service = await KernelService.open({ stateDir: sandbox("per-run"), reviewerPin: key.pin });
    try {
      const first = await startRun(service);
      const second = await startRun(service);
      expect(first).not.toBe(second);
      expect(existsSync(join(service.stateDir, "runs", first, "kernel.db"))).toBe(true);
      expect(existsSync(join(service.stateDir, "runs", second, "kernel.db"))).toBe(true);
      expect(existsSync(join(service.stateDir, "runs", first, "runs"))).toBe(false);

      const firstPrepare = await prepareRun(service, first);
      const secondPrepare = await prepareRun(service, second, { "other.txt": "other\n" });
      expect(firstPrepare["snapshotDigest"]).not.toBe(secondPrepare["snapshotDigest"]);
      await approve(service, first, taskOf(firstPrepare), key);
      const committed = await service.invoke("self_kernel_commit", {
        runId: first,
        snapshotDigest: firstPrepare["snapshotDigest"],
        attempt: 1,
      });
      expect(committed).toMatchObject({ state: "advanced" });
      const secondStatus = (await service.invoke("self_kernel_status", { runId: second })) as Record<string, unknown>;
      expect(secondStatus["milestone"]).toMatchObject({ state: "awaiting_review", attempt: 1 });
      const firstStatus = (await service.invoke("self_kernel_status", { runId: first })) as Record<string, unknown>;
      expect(firstStatus["milestone"]).toMatchObject({ state: "advanced" });
    } finally {
      await service.close();
    }
  });
});

describe("state root", () => {
  it("holds one exclusive lock per state directory and keeps data on close", async () => {
    const stateDir = sandbox("lock");
    const service = await KernelService.open({ stateDir });
    const runId = await startRun(service);
    expect(existsSync(join(stateDir, "server.lock"))).toBe(true);
    await failsWith("E_BUSY", KernelService.open({ stateDir }));
    const worker = readFileSync(service.workerTokenFile, "utf8");
    const admin = readFileSync(service.adminTokenFile, "utf8");
    const serverId = service.serverId;
    await service.close();
    expect(existsSync(join(stateDir, "server.lock"))).toBe(false);
    expect(existsSync(join(stateDir, "runs", runId, "kernel.db"))).toBe(true);

    const reopened = await KernelService.open({ stateDir });
    try {
      expect(reopened.serverId).toBe(serverId);
      expect(reopened.instanceId).not.toBe(service.instanceId);
      expect(readFileSync(reopened.workerTokenFile, "utf8")).toBe(worker);
      expect(readFileSync(reopened.adminTokenFile, "utf8")).toBe(admin);
      const status = (await reopened.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["run"]).toMatchObject({ runId, workerKernelId: WORKER_ID });
    } finally {
      await reopened.close();
    }
  });

  it("refuses to adopt an unowned or symlinked state root", async () => {
    const foreign = sandbox("foreign");
    writeFileSync(join(foreign, "someone-else.db"), "not mine");
    await failsWith("E_UNSAFE_PATH", KernelService.open({ stateDir: foreign }));
    expect(existsSync(join(foreign, "service.json"))).toBe(false);
    expect(existsSync(join(foreign, "someone-else.db"))).toBe(true);

    const real = sandbox("symlink-target");
    const link = join(sandbox("symlink-root"), "state-link");
    symlinkSync(real, link);
    await failsWith("E_UNSAFE_PATH", KernelService.open({ stateDir: link }));

    const fileRoot = join(sandbox("file-root"), "not-a-directory");
    writeFileSync(fileRoot, "x");
    await failsWith("E_UNSAFE_PATH", KernelService.open({ stateDir: fileRoot }));

    await failsWith("E_INVALID_ARGS", KernelService.open({ stateDir: "relative/state" }));
  });

  it("keeps a reviewer pin immutable once configured", async () => {
    const key = reviewer("reviewer-a");
    const other = reviewer("reviewer-b");
    const stateDir = sandbox("pin-immutable");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    await service.close();
    await failsWith("E_PIN_IMMUTABLE", KernelService.open({ stateDir, reviewerPin: other.pin }));
    const same = await KernelService.open({ stateDir, reviewerPin: key.pin });
    await same.close();

    const rejected = sandbox("pin-validation");
    await failsWith("E_INVALID_ARGS", KernelService.open({
      stateDir: join(rejected, "worker-role"),
      reviewerPin: { ...key.pin, roles: ["reviewer", "worker"] },
    }));
    await failsWith("E_INVALID_ARGS", KernelService.open({
      stateDir: join(rejected, "self-id"),
      reviewerPin: { ...key.pin, kernelId: WORKER_ID, spiffeId: `spiffe://self.local/kernel/${WORKER_ID}` },
    }));
    await failsWith("E_INVALID_ARGS", KernelService.open({
      stateDir: join(rejected, "wrong-path"),
      reviewerPin: { ...key.pin, spiffeId: "spiffe://self.local/kernel/other-peer" },
    }));
    await failsWith("E_INVALID_ARGS", KernelService.open({
      stateDir: join(rejected, "not-p256"),
      reviewerPin: {
        ...key.pin,
        publicKeyPem: generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey
          .export({ type: "spki", format: "pem" })
          .toString(),
      },
    }));
  });

  it("confines staged bytes to service-owned run state", async () => {
    const key = reviewer();
    const stateDir = sandbox("staging");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    try {
      const runId = await startRun(service);
      await prepareRun(service, runId, { "a/one.txt": "one\n", "a/b/two.txt": "two\n" });
      const staged = readdirSync(join(stateDir, "runs", runId, "bundles"));
      expect(staged.length).toBeGreaterThan(0);
      expect(readFileSync(join(stateDir, "runs", runId, "bundles", staged[0]!, "a", "one.txt"), "utf8")).toBe("one\n");
      expect(existsSync(join(stateDir, "snapshots"))).toBe(false);
      expect(existsSync(join(stateDir, "runs", runId, "artifacts", "snapshots"))).toBe(true);
    } finally {
      await service.close();
    }
  });
});
