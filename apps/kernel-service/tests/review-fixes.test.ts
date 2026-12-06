/**
 * Review-fix coverage for the service engine: strict approval evidence,
 * canonical reviewer SPIFFE ids before any registry write, residency eviction
 * that closes a session before dropping it, and the serialized mutation queue
 * behind concurrent commits and prepares.
 *
 * Everything here is local: ephemeral P-256 reviewer keys are generated per
 * test, never written to disk, and no provider/model call is made. Durable
 * positive claims come only from a read-only SQLite connection after close.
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
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { afterAll, describe, expect, it } from "vitest";
import { canonicalJson, sha256Hex, type ReviewTaskRequest } from "@self/contracts";
import { KernelService } from "../src/service.js";
import { SERVICE_PROTOCOL, type PublicReviewerPin } from "../src/protocol.js";

const SANDBOX = join(process.env["TMPDIR"] ?? tmpdir(), "opencode");
mkdirSync(SANDBOX, { recursive: true, mode: 0o700 });
const created: string[] = [];

/** Kept in step with the engine's private residency and staging caps. */
const MAX_KEPT_STAGING_BUNDLES = 8;

interface Reviewer {
  pin: PublicReviewerPin;
  privatePem: string;
  fingerprint: string;
}

function sandbox(label: string): string {
  const dir = mkdtempSync(join(SANDBOX, `review-fixes-${label}-`));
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

/** The restricted external signer: canonical ES256 JWS over the canonical payload. */
function signReview(key: Reviewer, payload: Record<string, unknown>): Record<string, unknown> {
  const header = Buffer.from(canonicalJson({ alg: "ES256", kid: key.fingerprint }), "utf8").toString("base64url");
  const body = Buffer.from(canonicalJson(payload), "utf8").toString("base64url");
  const signature = signBytes("sha256", Buffer.from(`${header}.${body}`, "utf8"), {
    key: createPrivateKey(key.privatePem),
    dsaEncoding: "ieee-p1363",
  });
  return {
    payload,
    signature: { alg: "ES256", kid: key.fingerprint, jws: `${header}.${body}.${signature.toString("base64url")}` },
  };
}

/** An approval addressed to an actual dispatched review task, with overridable evidence. */
function approvalFor(
  task: ReviewTaskRequest,
  key: Reviewer,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return signReview(key, {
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
  });
}

function taskOf(response: Record<string, unknown>): ReviewTaskRequest {
  const task = response["task"];
  if (!task || typeof task !== "object") throw new Error("the service returned no review task");
  return task as ReviewTaskRequest;
}

/** Independent SQLite audit after an operation settles or after service close. */
function audit(stateDir: string, runId: string): {
  advancedTransitions: number;
  approvals: number;
  consumedApprovals: number;
  milestoneState: string | undefined;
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
    return {
      advancedTransitions: scalar("SELECT COUNT(*) FROM transitions WHERE to_state = 'advanced'"),
      approvals: scalar("SELECT COUNT(*) FROM approvals"),
      consumedApprovals: scalar("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL"),
      milestoneState: milestone ? String(milestone["state"]) : undefined,
    };
  } finally {
    db.close();
  }
}

/** Independent durable audit of the service registry, read after the service closed. */
function registry(stateDir: string): { runs: number; pins: Array<{ kernelId: string; spiffeId: string }> } {
  const db = new DatabaseSync(join(stateDir, "service.db"), { readOnly: true });
  try {
    const runs = db.prepare("SELECT COUNT(*) AS n FROM runs").get() as { n: number };
    const pins = db
      .prepare("SELECT kernel_id, spiffe_id FROM reviewer_pins")
      .all() as Array<{ kernel_id: string; spiffe_id: string }>;
    return {
      runs: Number(runs.n),
      pins: pins.map((row) => ({ kernelId: row.kernel_id, spiffeId: row.spiffe_id })),
    };
  } finally {
    db.close();
  }
}

async function failsWith(code: string, work: Promise<unknown>): Promise<string> {
  try {
    await work;
  } catch (error) {
    const serviceError = error as { code?: string; message?: string };
    expect(serviceError.code, `${String(serviceError.code)}: ${String(serviceError.message)}`).toBe(code);
    return String(serviceError.message);
  }
  throw new Error(`expected a rejection with code ${code}`);
}

async function startRun(service: KernelService): Promise<string> {
  const started = await service.invoke("self_kernel_start_run", {});
  return String(started["runId"]);
}

async function prepareRun(service: KernelService, runId: string, content = "candidate v1\n"): Promise<Record<string, unknown>> {
  return service.invoke("self_kernel_prepare", {
    runId,
    files: [{ path: "candidate.txt", content }],
  });
}

/**
 * Test-only window on the private residency cache. It observes and, in one
 * case, spies the teardown of real Kernel sessions; it never replaces the cache.
 */
type ResidentHandle = { close(): Promise<void> };
function residency(service: KernelService): Map<string, ResidentHandle> {
  return (service as unknown as { kernels: Map<string, ResidentHandle> }).kernels;
}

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

describe("approval evidence", () => {
  it("refuses an approval whose evidence set is not exactly the obligation's", async () => {
    const key = reviewer();
    const stateDir = sandbox("evidence");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    try {
      runId = await startRun(service);
      const prepare = await prepareRun(service, runId);
      const task = taskOf(prepare);
      const digest = String(prepare["snapshotDigest"]);
      const required = [
        { label: "snapshot-digest", digest },
        { label: "test-trace", digest: sha256Hex(`test-trace:${task.taskId}`) },
      ];

      // Each refusal must be refused by the service, not merely recorded, and
      // must leave the run exactly as it was: no approval, no state change.
      const refused = async (evidence: unknown[]): Promise<void> => {
        await failsWith(
          "E_INVALID_ARGS",
          service.invoke("self_kernel_submit_review", { runId, review: approvalFor(task, key, { evidence }) }),
        );
        const status = (await service.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
        expect(status).toMatchObject({ run: { status: "blocked" } });
        expect(status["milestone"]).toMatchObject({ state: "awaiting_review", snapshotDigest: digest, attempt: 1 });
        expect(status["approvals"]).toEqual([]);
        expect((status["obligations"] as Array<Record<string, unknown>>).map((row) => row["state"])).toEqual([
          "dispatched",
        ]);
        expect(audit(stateDir, runId)).toMatchObject({ approvals: 0, consumedApprovals: 0, advancedTransitions: 0 });
      };

      // The engine accepts a superset of the labels, so padding is only stopped here.
      await refused([...required, { label: "operator-note", digest: sha256Hex("a note") }]);
      // A repeated label collapses into one in the engine's label set.
      await refused([...required, ...required]);
      // An approval that ignores test-trace entirely must not advance anything.
      await refused([required[0]!]);
      // An all-zero digest is contract-valid 64-hex and is the placeholder shape.
      await refused([required[0]!, { label: "test-trace", digest: "0".repeat(64) }]);

      // The corrected approval still works on the same task, so a refusal is not
      // a silent consumption of the reviewer's single result.
      const submitted = (await service.invoke("self_kernel_submit_review", {
        runId,
        review: approvalFor(task, key, { evidence: required }),
      })) as Record<string, unknown>;
      expect(submitted).toMatchObject({ accepted: true, state: "approved", obligationState: "satisfied", approvals: 1 });
      const committed = (await service.invoke("self_kernel_commit", {
        runId,
        snapshotDigest: digest,
        attempt: 1,
      })) as Record<string, unknown>;
      expect(committed).toMatchObject({ advanced: true, alreadyApplied: false, state: "advanced" });
    } finally {
      await service.close();
    }

    // Durable proof: the five submissions above left exactly one approval and
    // one advance behind, from the valid evidence set only.
    expect(audit(stateDir, runId)).toMatchObject({
      approvals: 1,
      consumedApprovals: 1,
      advancedTransitions: 1,
      milestoneState: "advanced",
    });
  });

  it("keeps a rejection permissive because findings carry it", async () => {
    const key = reviewer();
    const stateDir = sandbox("evidence-reject");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    try {
      runId = await startRun(service);
      const prepare = await prepareRun(service, runId);
      const task = taskOf(prepare);
      const rejected = (await service.invoke("self_kernel_submit_review", {
        runId,
        review: approvalFor(task, key, {
          verdict: "reject",
          evidence: [],
          findings: [{ code: "unproven_tests", severity: "blocking", message: "no test trace was shown" }],
        }),
      })) as Record<string, unknown>;
      expect(rejected).toMatchObject({ accepted: true, verdict: "reject", state: "rejected", obligationState: "rejected" });
      await failsWith(
        "E_DENIED",
        service.invoke("self_kernel_commit", {
          runId,
          snapshotDigest: String(prepare["snapshotDigest"]),
          attempt: 1,
        }),
      );
    } finally {
      await service.close();
    }
    expect(audit(stateDir, runId)).toMatchObject({ advancedTransitions: 0, milestoneState: "rejected" });
  });
});

describe("reviewer pin identity", () => {
  it("refuses a non-canonical SPIFFE id and keeps the same state root usable", async () => {
    const key = reviewer("reviewer-port");
    const stateDir = sandbox("pin-canonical");

    // A run recorded first must survive a later refused pin configuration.
    const first = await KernelService.open({ stateDir });
    const runId = await startRun(first);
    const serverId = first.serverId;
    await first.close();

    // None of these may ever be written to the registry: an authority port and a
    // wrong path are different identities, and a trust domain is lowercase, so a
    // variant spelling would persist as a second row for one reviewer.
    for (const spiffeId of [
      `spiffe://self.local:8443/kernel/${key.pin.kernelId}`,
      `spiffe://Self.local/kernel/${key.pin.kernelId}`,
      `spiffe://self.local/agents/${key.pin.kernelId}`,
      `spiffe://self.local/kernel/${key.pin.kernelId}/extra`,
    ]) {
      await failsWith("E_INVALID_ARGS", KernelService.open({ stateDir, reviewerPin: { ...key.pin, spiffeId } }));
    }

    // The same root still boots, still owns the same server id and run history.
    const reopened = await KernelService.open({ stateDir, reviewerPin: key.pin });
    try {
      const handshake = (await reopened.invoke("self_kernel_handshake", {
        serviceProtocol: SERVICE_PROTOCOL,
        nonce: `nonce-${randomUUID()}`,
        requiredProfiles: [],
      })) as Record<string, unknown>;
      expect(handshake).toMatchObject({ serverId, reviewerConfigured: true });
      const marker = JSON.parse(readFileSync(join(stateDir, "service.json"), "utf8")) as { serverId: string };
      expect(marker.serverId).toBe(serverId);
      const status = (await reopened.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["run"]).toMatchObject({ runId });
    } finally {
      await reopened.close();
    }

    // Only the canonical identity ever reached the registry, exactly once.
    const stored = registry(stateDir);
    expect(stored.pins).toEqual([
      { kernelId: key.pin.kernelId, spiffeId: `spiffe://self.local/kernel/${key.pin.kernelId}` },
    ]);
    expect(stored.runs).toBe(1);
  });

  it("keeps durable revocation across a refused pin configuration", async () => {
    const key = reviewer("reviewer-revoked");
    const stateDir = sandbox("pin-revocation");
    const configured = await KernelService.open({ stateDir, reviewerPin: key.pin });
    try {
      expect(await configured.revokeReviewer(key.pin.kernelId)).toMatchObject({ revoked: true });
    } finally {
      await configured.close();
    }

    // A refused open must not clear the revocation record on its way out, and
    // the revoked identity stays revoked for every later reopen.
    await failsWith(
      "E_INVALID_ARGS",
      KernelService.open({
        stateDir,
        reviewerPin: { ...key.pin, spiffeId: `spiffe://self.local:8443/kernel/${key.pin.kernelId}` },
      }),
    );
    await failsWith("E_UNAUTHORIZED_PEER", KernelService.open({ stateDir, reviewerPin: key.pin }));
  });
});

describe("kernel residency", () => {
  it("closes an idle session before dropping it, and keeps one that fails to close", async () => {
    const key = reviewer();
    const stateDir = sandbox("residency");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    const opened: string[] = [];
    const closedRuns: string[] = [];
    const reachableWhileClosing = new Map<string, boolean>();
    const restored: Array<[string, () => Promise<void>]> = [];
    try {
      // Spy on the real handles so the close/drop order is observable.
      const instrument = (): void => {
        for (const [runId, handle] of residency(service)) {
          if (restored.some(([id]) => id === runId)) continue;
          const original = handle.close.bind(handle);
          restored.push([runId, original]);
          handle.close = async () => {
            reachableWhileClosing.set(runId, residency(service).has(runId));
            closedRuns.push(runId);
            return original();
          };
        }
      };

      // Open runs until the resident set stops growing: one idle session is closed.
      let cap = 0;
      while (opened.length < 40) {
        opened.push(await startRun(service));
        instrument();
        if (residency(service).size < opened.length) {
          cap = residency(service).size;
          break;
        }
      }
      expect(cap, "the engine must cap resident kernel sessions").toBeGreaterThan(0);
      const evicted = opened.filter((runId) => !residency(service).has(runId));
      expect(evicted).toHaveLength(1);
      // Nothing may be dropped from the cache without being closed first.
      expect(closedRuns).toContain(evicted[0]);
      expect(reachableWhileClosing.get(evicted[0]!)).toBe(true);

      // An evicted run stays durable and reopens on demand.
      const status = (await service.invoke("self_kernel_status", { runId: evicted[0]! })) as Record<string, unknown>;
      expect(status["run"]).toMatchObject({ runId: evicted[0] });
      // Reopening it pays with another idle session, so the cap still holds.
      expect(residency(service).size).toBe(cap);
      expect(residency(service).has(evicted[0]!)).toBe(true);
    } finally {
      for (const [runId, original] of restored.splice(0)) {
        const handle = residency(service).get(runId);
        if (handle) handle.close = original;
      }
      await service.close();
    }
    // Every run survives its session being closed and reopened.
    expect(registry(stateDir).runs).toBe(opened.length);
  });

  it("moves to the next idle session when a close fails, and refuses when none can close", async () => {
    const key = reviewer();
    const stateDir = sandbox("eviction-failure");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    const opened: string[] = [];
    try {
      let cap = 0;
      while (opened.length < 40) {
        opened.push(await startRun(service));
        if (residency(service).size < opened.length) {
          cap = residency(service).size;
          break;
        }
      }
      expect(cap).toBeGreaterThan(0);
      // Reopen the evicted run so the cache is exactly at the cap again.
      const cold = opened.find((runId) => !residency(service).has(runId))!;
      await service.invoke("self_kernel_status", { runId: cold });
      expect(residency(service).size).toBe(cap);

      // The first idle candidate now refuses to close.
      const victimId = [...residency(service).keys()][0]!;
      const victim = residency(service).get(victimId)!;
      const originalClose = victim.close.bind(victim);
      victim.close = async () => {
        throw new Error("simulated teardown failure");
      };
      try {
        const nextRun = await startRun(service);
        opened.push(nextRun);
        // An un-closed session stays reachable instead of leaking its handles.
        expect(residency(service).has(victimId), "a session that failed to close stays reachable").toBe(true);
        expect(residency(service).has(nextRun)).toBe(true);
        expect(residency(service).size).toBe(cap);
        // A different idle session paid for the new one.
        const idle = [...residency(service).keys()].filter((runId) => runId !== victimId);
        expect(idle.length).toBe(cap - 1);
      } finally {
        victim.close = originalClose;
      }

      // When no idle session can close, the new run is refused and dropped.
      const handles = [...residency(service).entries()];
      const saved = handles.map(([runId, handle]) => [runId, handle.close.bind(handle)] as const);
      for (const [, handle] of handles) {
        handle.close = async () => {
          throw new Error("simulated teardown failure");
        };
      }
      const residentBefore = [...residency(service).keys()];
      try {
        await failsWith("E_LIMIT", service.invoke("self_kernel_start_run", {}));
      } finally {
        for (const [runId, original] of saved) {
          const handle = residency(service).get(runId);
          if (handle) handle.close = original;
        }
      }
      // A refused run may not keep a registry row or a stranded session.
      expect([...residency(service).keys()]).toEqual(residentBefore);
    } finally {
      await service.close();
    }
    // Only successful starts are recorded: the run refused with E_LIMIT left no
    // registry row and no run directory behind.
    expect(registry(stateDir).runs).toBe(opened.length);
    expect(readdirSync(join(stateDir, "runs")).sort()).toEqual([...opened].sort());
  });
});

describe("serialized mutations", () => {
  it("commits one advance under eight concurrent commits", async () => {
    const key = reviewer();
    const stateDir = sandbox("concurrent-commit");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    let digest = "";
    try {
      runId = await startRun(service);
      const prepare = await prepareRun(service, runId);
      const task = taskOf(prepare);
      digest = String(prepare["snapshotDigest"]);
      await service.invoke("self_kernel_submit_review", { runId, review: approvalFor(task, key) });

      const results = await Promise.all(
        Array.from({ length: 8 }, () => service.invoke("self_kernel_commit", { runId, snapshotDigest: digest, attempt: 1 })),
      );
      const advanced = results.filter((row) => row["advanced"] === true && row["alreadyApplied"] === false);
      const replays = results.filter((row) => row["alreadyApplied"] === true);
      expect(advanced).toHaveLength(1);
      expect(replays).toHaveLength(7);
      expect(new Set(results.map((row) => row["state"]))).toEqual(new Set(["advanced"]));
    } finally {
      await service.close();
    }
    // Durable proof, independent of the service's own view.
    expect(audit(stateDir, runId)).toMatchObject({
      advancedTransitions: 1,
      approvals: 1,
      consumedApprovals: 1,
      milestoneState: "advanced",
    });
  });

  it("gives every concurrent prepare its own attempt and bounds staging bundles", async () => {
    const key = reviewer();
    const stateDir = sandbox("concurrent-prepare");
    const service = await KernelService.open({ stateDir, reviewerPin: key.pin });
    let runId = "";
    try {
      runId = await startRun(service);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => prepareRun(service, runId, `candidate ${randomUUID()}\n`)),
      );
      expect(results.map((row) => row["attempt"]).sort((left, right) => Number(left) - Number(right))).toEqual(
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
      );
      const taskIds = new Set(results.map((row) => taskOf(row).taskId));
      expect(taskIds.size).toBe(10);
      expect(new Set(results.map((row) => row["snapshotDigest"])).size).toBe(10);
      // Each prepare prunes the service-owned staging tree to its own newest bundles.
      expect(readdirSync(join(stateDir, "runs", runId, "bundles")).length).toBeLessThanOrEqual(
        MAX_KEPT_STAGING_BUNDLES,
      );
      const status = (await service.invoke("self_kernel_status", { runId })) as Record<string, unknown>;
      expect(status["milestone"]).toMatchObject({ state: "awaiting_review", attempt: 10 });
    } finally {
      await service.close();
    }
    expect(audit(stateDir, runId).advancedTransitions).toBe(0);
  });
});
