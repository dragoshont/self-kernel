/**
 * Authenticated Self-Kernel service engine.
 *
 * The service owns a private state root, the durable server identity, the
 * worker/admin credentials, one reference {@link Kernel} session per run and a
 * durable service registry. It exposes the seven `self_kernel_*` tools as a
 * plain in-process API: transports (MCP over loopback HTTP, the OpenCode stdio
 * bridge) and the admin HTTP route belong to `server.ts`/`main.ts`.
 *
 * Trust boundary: this is a trusted local native host, not OS confinement, not
 * hostile-same-user protection, not provider-egress mediation and not remote
 * attestation. The handshake reports a locally configured public reviewer pin;
 * it proves nothing cryptographically about the caller. Review authority comes
 * only from an externally signed ES256 result made by the pinned public key.
 */
import {
  createPublicKey,
  randomBytes,
  randomUUID,
  timingSafeEqual,
  verify as verifySignature,
  type KeyObject,
} from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve as resolvePath, sep } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  canonicalJson,
  isKernelError,
  isSignedReviewResult,
  KERNEL_API_VERSION,
  sha256Hex,
  type ReviewResultPayload,
  type ReviewTaskAck,
  type ReviewTaskRequest,
  type SignedReviewResult,
} from "@self/contracts";
import { Kernel } from "@self/kernel";
import { createReviewPolicyModule, type ReviewPolicyConfig } from "@self/module-review-policy";
import {
  MAX_BUNDLE_BYTES,
  MAX_FILES,
  MILESTONE_ID,
  PublicReviewerPinSchema,
  SERVICE_PROTOCOL,
  SUPPORTED_PROFILES,
  ServiceError,
  TOOL_NAMES,
  ToolInputs,
  WORKER_ID,
  WORKER_PRINCIPAL,
  type Handshake,
  type PublicReviewerPin,
  type ToolName,
} from "./protocol.js";

/** Kernel session identity of this service host; never a reviewer identity. */
const SERVICE_KERNEL_ID = "self-kernel-service";
/** One milestone is governed by this service profile. */
const POLICY_EVIDENCE = ["snapshot-digest", "test-trace"] as const;
const MAX_RUNS = 64;
const MAX_OPEN_KERNELS = 16;
const MAX_ATTEMPTS_PER_RUN = 100;
const MAX_KEPT_STAGING_BUNDLES = 8;
const REVIEW_TASK_UNASSIGNED = {
  kernelId: "unassigned",
  spiffeId: "spiffe://self.local/kernel/unassigned",
  role: "reviewer",
} as const;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const TOKEN_PATTERN = /^[0-9a-f]{64}$/u;
const BUNDLED_TASK_PATTERN = /^b[0-9a-f-]{36}$/u;

const MARKER_FILE = "service.json";
const REGISTRY_FILE = "service.db";
const LOCK_FILE = "server.lock";
const WORKER_TOKEN_FILE = "worker.token";
const ADMIN_TOKEN_FILE = "admin.token";
const RUNS_DIR = "runs";

const REGISTRY_SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviewer_pins (
  kernel_id TEXT PRIMARY KEY,
  spiffe_id TEXT NOT NULL,
  trust_domain TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  roles_json TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  configured_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS revocations (
  fingerprint TEXT PRIMARY KEY,
  kernel_id TEXT NOT NULL,
  revoked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  kernel_dir TEXT NOT NULL,
  created_at TEXT NOT NULL,
  status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_tasks (
  task_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  milestone_id TEXT NOT NULL,
  snapshot_digest TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  reviewer_kernel_id TEXT,
  request_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS review_tasks_run_idx ON review_tasks (run_id, attempt);
`;

export interface KernelServiceOptions {
  /** Private state root. Created `0700`; an unowned nonempty root is refused. */
  stateDir: string;
  /** Public reviewer pin. Immutable once configured; revocation is sticky. */
  reviewerPin?: PublicReviewerPin;
}

interface Pin {
  kernelId: string;
  spiffeId: string;
  trustDomain: string;
  fingerprint: string;
  roles: string[];
  publicKeyPem: string;
  configuredAt: string;
  key: KeyObject;
}

interface RunRow {
  runId: string;
  kernelDir: string;
  createdAt: string;
  status: string;
}

interface BundleFile {
  path: string;
  bytes: Buffer;
}

type Row = Record<string, unknown>;

/**
 * Durable service engine behind the worker tools and the admin revoke route.
 * Every state mutation runs through one serialized queue, so a check such as
 * "current reviewer is active" cannot interleave with a commit.
 */
export class KernelService {
  readonly stateDir: string;
  readonly serverId: string;
  readonly instanceId: string = randomUUID();
  readonly workerTokenFile: string;
  readonly adminTokenFile: string;

  private readonly registry: DatabaseSync;
  private readonly lockFile: string;
  private readonly lockLease: string;
  private pin: Pin | undefined;
  private readonly revokedFingerprints = new Set<string>();
  private readonly revokedKernels = new Map<string, string>();
  private readonly kernels = new Map<string, Kernel>();
  private readonly busy = new Map<string, number>();
  private queue: Promise<void> = Promise.resolve();
  private lockHeld = false;
  private closePromise: Promise<void> | undefined;
  private closed = false;

  private constructor(
    options: KernelServiceOptions,
    registry: DatabaseSync,
    serverId: string,
    pin: Pin | undefined,
    lockLease: string,
  ) {
    this.stateDir = options.stateDir;
    this.registry = registry;
    this.serverId = serverId;
    this.pin = pin;
    this.lockFile = join(this.stateDir, LOCK_FILE);
    this.lockLease = lockLease;
    this.workerTokenFile = join(this.stateDir, WORKER_TOKEN_FILE);
    this.adminTokenFile = join(this.stateDir, ADMIN_TOKEN_FILE);
  }

  /** Boot (or reopen) a service state root. Idempotent across restarts. */
  static async open(options: KernelServiceOptions): Promise<KernelService> {
    if (!isAbsolute(options.stateDir)) {
      throw new ServiceError("E_INVALID_ARGS", "stateDir must be an absolute path");
    }
    const stateDir = resolvePath(options.stateDir);
    bootStateRoot(stateDir);
    const serverId = readServerId(stateDir);
    const lockLease = acquireLock(stateDir);
    let registry: DatabaseSync | undefined;
    try {
      ensureToken(join(stateDir, WORKER_TOKEN_FILE));
      ensureToken(join(stateDir, ADMIN_TOKEN_FILE));
      if (readFileSync(join(stateDir, WORKER_TOKEN_FILE), "utf8").trim() === readFileSync(join(stateDir, ADMIN_TOKEN_FILE), "utf8").trim()) {
        throw new ServiceError("E_UNSAFE_PATH", "worker and admin credentials must be distinct");
      }
      const db = openRegistry(join(stateDir, REGISTRY_FILE));
      registry = db;
      const stored = loadStoredPin(db);
      const revocations = loadRevocations(db);
      let pin: Pin | undefined;
      if (options.reviewerPin !== undefined) {
        const candidate = validatePin(options.reviewerPin);
        const sameIdentity =
          stored !== undefined &&
          stored.fingerprint === candidate.fingerprint &&
          stored.kernelId === candidate.kernelId &&
          stored.spiffeId === candidate.spiffeId &&
          JSON.stringify(stored.roles) === JSON.stringify(candidate.roles);
        if (sameIdentity && stored) {
          pin = { ...candidate, configuredAt: stored.configuredAt };
        } else if (stored) {
          throw new ServiceError(
            "E_PIN_IMMUTABLE",
            "a reviewer pin is already configured for this service state",
          );
        } else if (
          revocations.kernels.has(candidate.kernelId) ||
          revocations.fingerprints.has(candidate.fingerprint)
        ) {
          throw new ServiceError(
            "E_UNAUTHORIZED_PEER",
            "this reviewer identity was revoked and cannot be reactivated",
          );
        } else {
          pin = { ...candidate, configuredAt: new Date().toISOString() };
          const configured = pin;
          transaction(db, () => {
            db
              .prepare(
                `INSERT INTO reviewer_pins
                   (kernel_id, spiffe_id, trust_domain, fingerprint, roles_json, public_key_pem, configured_at, revoked_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
              )
              .run(
                configured.kernelId,
                configured.spiffeId,
                configured.trustDomain,
                configured.fingerprint,
                JSON.stringify(configured.roles),
                configured.publicKeyPem,
                configured.configuredAt,
              );
          });
        }
      } else {
        pin = stored;
      }
      const service = new KernelService({ stateDir }, registry, serverId, pin, lockLease);
      for (const fingerprint of revocations.fingerprints) service.revokedFingerprints.add(fingerprint);
      for (const [kernelId, at] of revocations.kernels) service.revokedKernels.set(kernelId, at);
      db.prepare(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      )
        .run("lastInstanceId", service.instanceId);
      service.lockHeld = true;
      return service;
    } catch (error) {
      try {
        registry?.close();
      } catch {
        // the registry may never have opened
      }
      releaseLock(stateDir, lockLease);
      throw asServiceError(error);
    }
  }

  /** Constant-time bearer check. Worker credentials never satisfy the admin role. */
  authorize(header: string | undefined | null, role: "worker" | "admin"): boolean {
    if (this.closed) return false;
    if (typeof header !== "string") return false;
    const match = /^Bearer[ \t]+([A-Za-z0-9._~+/-]+)$/iu.exec(header);
    const presented = match?.[1];
    if (!presented) return false;
    const expected = role === "admin" ? this.readToken(this.adminTokenFile) : this.readToken(this.workerTokenFile);
    return constantTimeEquals(presented, expected);
  }

  /**
   * Invoke one of the seven worker tools. Arguments are validated against the
   * shared strict tool schema before any effect, and an already-aborted signal
   * is refused before any effect.
   */
  async invoke(name: ToolName, args: unknown, signal?: AbortSignal): Promise<Record<string, unknown>> {
    if (this.closed) throw new ServiceError("E_CLOSED", "the service is closed");
    if (!TOOL_NAMES.includes(name)) {
      throw new ServiceError("E_UNSUPPORTED_SEMANTICS", `unknown tool ${String(name)}`);
    }
    if (signal?.aborted) throw cancelled("aborted before the invocation started");
    return this.serialize(async () => {
      try {
        if (this.closed) throw new ServiceError("E_CLOSED", "the service is closed");
        if (signal?.aborted) throw cancelled("aborted before the invocation started");
        const parsed = parseToolArgs(name, args);
        if (signal?.aborted) throw cancelled("aborted before any effect");
        switch (name) {
          case "self_kernel_handshake":
            return this.handshakeResult(parsed);
          case "self_kernel_start_run":
            return await this.startRun();
          case "self_kernel_prepare":
            return await this.prepare(parsed, signal);
          case "self_kernel_submit_review":
            return await this.submitReview(parsed);
          case "self_kernel_commit":
            return await this.commit(parsed, signal);
          case "self_kernel_cancel":
            return await this.cancel(parsed);
          case "self_kernel_status":
            return await this.status(parsed);
        }
      } catch (error) {
        throw asServiceError(error);
      }
    });
  }

  /**
   * Admin-only durable revocation. Sticky: the fingerprint and identity stay
   * revoked in the registry, so re-supplying the same public pin later cannot
   * reactivate it. Active kernel sessions are revoked in-process too.
   */
  async revokeReviewer(reviewerId: string): Promise<Record<string, unknown>> {
    if (this.closed) throw new ServiceError("E_CLOSED", "the service is closed");
    return this.serialize(async () => {
      try {
        if (typeof reviewerId !== "string" || !IDENTIFIER_PATTERN.test(reviewerId)) {
          throw new ServiceError("E_INVALID_ARGS", "reviewerId is not a valid identifier");
        }
        const active = this.pin;
        if (!active || active.kernelId !== reviewerId) {
          const revokedAt = this.revokedKernels.get(reviewerId);
          if (revokedAt) {
            return {
              reviewerId,
              revoked: true,
              alreadyRevoked: true,
              revokedAt,
              runsNotified: 0,
            };
          }
          throw new ServiceError("E_UNAUTHORIZED_PEER", "reviewer is not actively paired");
        }
        const at = new Date().toISOString();
        transaction(this.registry, () => {
          this.registry
            .prepare("UPDATE reviewer_pins SET revoked_at = ? WHERE kernel_id = ? AND revoked_at IS NULL")
            .run(at, reviewerId);
          this.registry
            .prepare(
              `INSERT INTO revocations (fingerprint, kernel_id, revoked_at) VALUES (?, ?, ?)
               ON CONFLICT(fingerprint) DO NOTHING`,
            )
            .run(active.fingerprint, reviewerId, at);
        });
        this.pin = undefined;
        this.revokedFingerprints.add(active.fingerprint);
        this.revokedKernels.set(reviewerId, at);
        let runsNotified = 0;
        for (const kernel of this.kernels.values()) {
          try {
            kernel.revokeReviewer(reviewerId);
            runsNotified += 1;
          } catch {
            // Already revoked or never paired in that session: the durable
            // service revocation stands regardless of the core result.
          }
        }
        return {
          reviewerId,
          revoked: true,
          fingerprint: active.fingerprint,
          trustDomain: active.trustDomain,
          revokedAt: at,
          runsNotified,
        };
      } catch (error) {
        throw asServiceError(error);
      }
    });
  }

  /** Closes owned kernel sessions and the registry, and removes only the lock. */
  async close(): Promise<void> {
    this.closed = true;
    this.closePromise ??= this.serialize(async () => {
      // A kernel that cannot shut down cleanly must not keep the registry
      // open: its durable state stays on disk and is revalidated on reopen.
      await Promise.allSettled(
        [...this.kernels.values()].map((kernel) => kernel.close().catch(() => undefined)),
      );
      this.kernels.clear();
      try {
        this.registry.close();
      } catch {
        // already closed
      }
      if (this.lockHeld) {
        this.lockHeld = false;
        releaseLock(this.stateDir, this.lockLease);
      }
    });
    return this.closePromise;
  }

  // ---- tools ----

  private handshakeResult(args: Record<string, unknown>): Record<string, unknown> {
    const parsed = args as { serviceProtocol: string; nonce: string; requiredProfiles: string[] };
    if (parsed.serviceProtocol !== SERVICE_PROTOCOL) {
      throw new ServiceError(
        "E_UNSUPPORTED_CONTRACT",
        `this service speaks ${SERVICE_PROTOCOL}, not ${parsed.serviceProtocol}`,
      );
    }
    const supported: readonly string[] = SUPPORTED_PROFILES;
    const unknown = parsed.requiredProfiles.filter((profile) => !supported.includes(profile));
    if (unknown.length > 0) {
      throw new ServiceError(
        "E_UNSUPPORTED_CONTRACT",
        `unsupported profiles for this service: ${unknown.join(", ")}`,
      );
    }
    const handshake: Handshake = {
      serviceProtocol: SERVICE_PROTOCOL,
      serverId: this.serverId,
      instanceId: this.instanceId,
      nonce: parsed.nonce,
      kernelApiVersion: KERNEL_API_VERSION,
      profiles: [...SUPPORTED_PROFILES],
      tools: [...TOOL_NAMES],
      reviewerConfigured: this.pin !== undefined,
      effectBoundary: "milestone.advance",
      trustClass: "trusted-native",
    };
    return handshake as unknown as Record<string, unknown>;
  }

  private async startRun(): Promise<Record<string, unknown>> {
    const existing = this.registry
      .prepare("SELECT COUNT(*) AS count FROM runs")
      .get() as Row | undefined;
    if (Number(existing?.["count"] ?? 0) >= MAX_RUNS) {
      throw new ServiceError("E_LIMIT", `this service profile holds at most ${MAX_RUNS} runs`);
    }
    const runId = randomUUID();
    const kernelDir = `${RUNS_DIR}/${runId}`;
    const createdAt = new Date().toISOString();
    mkdirSync(this.runDirectory(runId), { recursive: true, mode: 0o700 });
    chmodSync(this.runDirectory(runId), 0o700);
    this.registry
      .prepare("INSERT INTO runs (run_id, kernel_dir, created_at, status) VALUES (?, ?, ?, ?)")
      .run(runId, kernelDir, createdAt, "active");
    try {
      const result = await this.withRun(runId, async (kernel, row) => ({
        runId: row.runId,
        status: kernelStoreStatus(kernel, row.runId),
        milestoneId: MILESTONE_ID,
        worker: { kernelId: WORKER_ID, identity: WORKER_PRINCIPAL, roles: ["worker"] },
        reviewerConfigured: this.pin !== undefined,
        createdAt: row.createdAt,
      }));
      return result;
    } catch (error) {
      // Roll back the registry row and the empty run directory so a failed boot
      // cannot leave an unusable run behind.
      this.registry.prepare("DELETE FROM runs WHERE run_id = ?").run(runId);
      rmSync(this.runDirectory(runId), { recursive: true, force: true });
      throw error;
    }
  }

  private async prepare(
    args: Record<string, unknown>,
    signal: AbortSignal | undefined,
  ): Promise<Record<string, unknown>> {
    const parsed = args as { runId: string; files: Array<{ path: string; content: string }> };
    const bundle = validateBundle(parsed.files);
    return this.withRun(parsed.runId, async (kernel, row) => {
      const milestone = kernel.store.getMilestone(row.runId, MILESTONE_ID);
      if ((milestone?.attempt ?? 0) >= MAX_ATTEMPTS_PER_RUN) {
        throw new ServiceError(
          "E_LIMIT",
          `run ${row.runId} reached ${MAX_ATTEMPTS_PER_RUN} attempts for ${MILESTONE_ID}`,
        );
      }
      if (signal?.aborted) throw cancelled("aborted before staging any bytes");
      const bundleDir = stageBundle(this.runDirectory(row.runId), bundle);
      let proposal;
      try {
        proposal = await kernel.proposeMilestone({
          runId: row.runId,
          milestoneId: MILESTONE_ID,
          sourceDir: bundleDir,
          context: { origin: "self-kernel-service", files: bundle.length },
        });
      } finally {
        pruneStaging(this.runDirectory(row.runId));
      }
      const obligation = proposal.obligations
        .filter((candidate) => candidate.attempt === proposal.attempt &&
          candidate.snapshotDigest === proposal.snapshotDigest)
        .at(-1);
      const task = obligation?.taskId ? this.taskRequest(obligation.taskId) : undefined;
      const snapshot = kernel.store.getSnapshot(proposal.snapshotDigest);
      return {
        runId: row.runId,
        milestoneId: proposal.milestoneId,
        snapshotDigest: proposal.snapshotDigest,
        attempt: proposal.attempt,
        state: proposal.state,
        blocked: proposal.blocked,
        ...(proposal.reason === undefined ? {} : { reason: proposal.reason }),
        task,
        dispatch: obligation
          ? {
              obligationId: obligation.id,
              state: obligation.state,
              taskId: obligation.taskId ?? null,
              reviewerId: obligation.reviewerKernelId ?? null,
              evidence: obligation.evidence,
              deadlineAt: obligation.deadlineAt,
              ...(obligation.lastError === undefined ? {} : { error: obligation.lastError }),
            }
          : { state: proposal.state === "awaiting_review" ? "no_obligation" : "not_required" },
        files: (snapshot?.files ?? []).map((file) => ({
          path: file.path,
          size: file.size,
          sha256: file.sha256,
        })),
      };
    });
  }

  private async submitReview(args: Record<string, unknown>): Promise<Record<string, unknown>> {
    const parsed = args as { runId: string; review: Record<string, unknown> };
    const review = parsed.review as unknown;
    if (!strictSignedReview(review)) {
      throw new ServiceError("E_INVALID_ARGS", "review must be a signed ES256 review result");
    }
    // Checked before any cold kernel is opened: a globally revoked identity is
    // refused even for an old run that is not resident.
    this.requireReviewerUsable(review.payload.reviewer.kernelId);
    const result = await this.withRun(parsed.runId, (kernel) => {
      // Checked against the live obligation, before the engine sees the verdict.
      this.requireExactEvidence(kernel, review as SignedReviewResult);
      return kernel.submitReview(review as SignedReviewResult);
    });
    return {
      runId: parsed.runId,
      accepted: result.accepted,
      state: result.state,
      obligationState: result.obligationState,
      approvals: result.approvals,
      required: result.required,
      reviewerId: review.payload.reviewer.kernelId,
      verdict: review.payload.verdict,
    };
  }

  private async commit(
    args: Record<string, unknown>,
    signal: AbortSignal | undefined,
  ): Promise<Record<string, unknown>> {
    const parsed = args as { runId: string; snapshotDigest: string; attempt: number };
    this.requireReviewerUsable();
    return this.withRun(parsed.runId, async (kernel, row) => {
      const milestone = kernel.store.getMilestone(row.runId, MILESTONE_ID);
      if (!milestone || milestone.snapshotDigest === null) {
        throw new ServiceError("E_INVALID_ARGS", `run ${row.runId} has no proposed ${MILESTONE_ID}`);
      }
      if (milestone.snapshotDigest !== parsed.snapshotDigest || milestone.attempt !== parsed.attempt) {
        throw new ServiceError(
          "E_STALE_APPROVAL",
          `commit must name the exact current snapshotDigest and attempt (current attempt ${milestone.attempt})`,
        );
      }
      const status = kernelStoreStatus(kernel, row.runId);
      if (status !== "active" && status !== "blocked") {
        throw new ServiceError("E_DENIED", `run ${row.runId} is ${status}`);
      }
      if (signal?.aborted) throw cancelled("aborted before the protected transition");
      const advanced = await kernel.advance(row.runId, MILESTONE_ID);
      return {
        runId: row.runId,
        milestoneId: MILESTONE_ID,
        snapshotDigest: milestone.snapshotDigest,
        attempt: milestone.attempt,
        advanced: advanced.advanced,
        state: advanced.state,
        alreadyApplied: advanced.alreadyApplied,
        reviewerConfigured: this.pin !== undefined,
      };
    });
  }

  private async cancel(args: Record<string, unknown>): Promise<Record<string, unknown>> {
    const parsed = args as { runId: string; reason: string };
    return this.withRun(parsed.runId, (kernel, row) => {
      kernel.cancelRun(row.runId, parsed.reason);
      this.registry.prepare("UPDATE runs SET status = ? WHERE run_id = ?").run("cancelled", row.runId);
      return {
        runId: row.runId,
        status: "cancelled",
        reason: parsed.reason,
        milestoneId: MILESTONE_ID,
        state: kernel.store.getMilestone(row.runId, MILESTONE_ID)?.state ?? "empty",
      };
    });
  }

  private async status(args: Record<string, unknown>): Promise<Record<string, unknown>> {
    const parsed = args as { runId: string };
    return this.withRun(parsed.runId, (kernel, row) => {
      const snapshot = kernel.status(row.runId, MILESTONE_ID);
      const pending = snapshot.obligations.find((obligation) =>
        ["pending", "dispatched", "dispatch_failed"].includes(obligation.state),
      );
      const task = pending?.taskId ? this.taskRequest(pending.taskId) : undefined;
      return {
        run: {
          runId: snapshot.run.runId,
          status: snapshot.run.status,
          workerKernelId: snapshot.run.workerKernelId,
          workerIdentity: snapshot.run.workerIdentity,
          roles: snapshot.run.workerRoles,
          createdAt: snapshot.run.createdAt,
          updatedAt: snapshot.run.updatedAt,
        },
        milestone: snapshot.milestone
          ? {
              milestoneId: snapshot.milestone.milestoneId,
              state: snapshot.milestone.state,
              attempt: snapshot.milestone.attempt,
              snapshotDigest: snapshot.milestone.snapshotDigest,
              updatedAt: snapshot.milestone.updatedAt,
            }
          : null,
        obligations: snapshot.obligations.map((obligation) => ({
          obligationId: obligation.id,
          milestoneId: obligation.milestoneId,
          snapshotDigest: obligation.snapshotDigest,
          attempt: obligation.attempt,
          state: obligation.state,
          requiredCount: obligation.requiredCount,
          excludeRoles: obligation.excludeRoles,
          evidence: obligation.evidence,
          taskId: obligation.taskId ?? null,
          reviewerId: obligation.reviewerKernelId ?? null,
          deadlineAt: obligation.deadlineAt,
          error: obligation.lastError ?? null,
        })),
        approvals: snapshot.approvals.map((approval) => ({
          reviewId: approval.reviewId,
          reviewerId: approval.reviewerId,
          verdict: approval.verdict,
          snapshotDigest: approval.snapshotDigest,
          attempt: approval.attempt,
          issuedAt: approval.issuedAt,
          expiresAt: approval.expiresAt,
          receivedAt: approval.receivedAt,
          consumedAt: approval.consumedAt ?? null,
        })),
        reviewerConfigured: this.pin !== undefined,
        ...(task === undefined ? {} : { task }),
      };
    });
  }

  // ---- review port ----

  /**
   * Records the durable review task for the external signer and acknowledges it
   * for the pinned reviewer. Without a pin the dispatch fails closed: the gate
   * keeps the obligation pending/`dispatch_failed` and never auto-approves.
   */
  private requestReview(request: ReviewTaskRequest): ReviewTaskAck {
    const pin = this.pin;
    if (!pin) {
      return {
        taskId: request.taskId,
        accepted: false,
        reason: "no public reviewer pin is configured for this service",
        reviewer: { ...REVIEW_TASK_UNASSIGNED },
      };
    }
    this.registry
      .prepare(
        `INSERT INTO review_tasks
           (task_id, run_id, milestone_id, snapshot_digest, attempt, reviewer_kernel_id, request_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(task_id) DO NOTHING`,
      )
      .run(
        request.taskId,
        request.runId,
        request.milestoneId,
        request.snapshotDigest,
        request.attempt,
        pin.kernelId,
        JSON.stringify(request),
        new Date().toISOString(),
      );
    return {
      taskId: request.taskId,
      accepted: true,
      reviewer: { kernelId: pin.kernelId, spiffeId: pin.spiffeId, role: "reviewer" },
    };
  }

  /**
   * Verifies a signed result against the CURRENT pin only, then returns the
   * kernel's own peer record so the gate can bind the approval to it.
   */
  private async verifyReview(
    signed: SignedReviewResult,
    kernel: () => Kernel,
  ): Promise<{ payload: ReviewResultPayload; reviewer: import("@self/kernel").PeerRecord }> {
    const pin = this.activePin();
    const payload = verifyPinnedReview(pin, signed);
    const peer = kernel().store.getPeer(pin.kernelId);
    if (!peer || peer.revokedAt || peer.fingerprint !== pin.fingerprint ||
        peer.spiffeId !== pin.spiffeId || !peer.roles.includes("reviewer")) {
      throw new ServiceError(
        "E_UNAUTHORIZED_PEER",
        "the pinned reviewer is not an active peer of this run session",
      );
    }
    return { payload: structuredClone(payload), reviewer: peer };
  }

  private activePin(): Pin {
    const pin = this.pin;
    if (!pin) {
      throw new ServiceError("E_UNAUTHORIZED_PEER", "no active public reviewer pin is configured");
    }
    return pin;
  }

  /** Global reviewer gate used by submit and commit before any cold open. */
  private requireReviewerUsable(claimedReviewerId?: string): void {
    if (this.pin) return;
    if (claimedReviewerId && this.revokedKernels.has(claimedReviewerId)) {
      throw new ServiceError(
        "E_UNAUTHORIZED_PEER",
        `reviewer ${claimedReviewerId} is revoked and cannot authorize a transition`,
      );
    }
    if (this.revokedKernels.size > 0) {
      // The configured authority was revoked: that stays the reason even
      // for a run that is cold on disk and for a commit that names no id.
      throw new ServiceError(
        "E_UNAUTHORIZED_PEER",
        "the configured reviewer authority is revoked and cannot authorize a transition",
      );
    }
    throw new ServiceError("E_NO_REVIEWER", "no active public reviewer pin is configured");
  }

  /**
   * An approval must address exactly the evidence its obligation requires: one
   * item per required label, no duplicate, no extra label, and a nonzero reference
   * instead of an all-zero placeholder. The engine only insists that the label
   * set is a superset and only compares the snapshot-digest item, so without
   * this service-side check an approval could pad its evidence, repeat one
   * label to look richer, or cite 0000... as a test trace and still advance the
   * milestone. The reviewer CLI already refuses these locally; the service must
   * not depend on a well-behaved signer. This does not establish the truth of
   * externally attested test evidence. A verdict other than "approve" keeps
   * the permissive shape, because findings, not evidence, carry a rejection.
   */
  private requireExactEvidence(kernel: Kernel, review: SignedReviewResult): void {
    const payload = review.payload;
    if (payload.verdict !== "approve") return;
    const obligation = kernel.store.getObligationByTaskId(payload.taskId);
    const required = obligation?.evidence ?? [];
    if (required.length === 0) {
      throw new ServiceError(
        "E_STALE_APPROVAL",
        `review task ${payload.taskId} no longer refers to a pending evidence requirement`,
      );
    }
    const seen = new Set<string>();
    for (const item of payload.evidence) {
      if (!required.includes(item.label)) {
        throw new ServiceError(
          "E_INVALID_ARGS",
          `evidence ${item.label} is not required by review task ${payload.taskId}`,
        );
      }
      if (seen.has(item.label)) {
        throw new ServiceError("E_INVALID_ARGS", `evidence label ${item.label} is duplicated`);
      }
      seen.add(item.label);
      // The contract already forces a 64-hex digest, so an all-zero digest is
      // the one placeholder shape that reaches this far and must not pass.
      if (/^0{64}$/u.test(item.digest)) {
        throw new ServiceError(
          "E_INVALID_ARGS",
          `evidence ${item.label} cites an all-zero placeholder digest`,
        );
      }
    }
    const missing = required.filter((label) => !seen.has(label));
    if (missing.length > 0) {
      throw new ServiceError(
        "E_INVALID_ARGS",
        `an approval must address the evidence the obligation requires: ${missing.join(", ")}`,
      );
    }
  }

  private taskRequest(taskId: string): ReviewTaskRequest | undefined {
    const row = this.registry
      .prepare("SELECT request_json FROM review_tasks WHERE task_id = ?")
      .get(taskId) as Row | undefined;
    const raw = row?.["request_json"];
    if (typeof raw !== "string") return undefined;
    try {
      return JSON.parse(raw) as ReviewTaskRequest;
    } catch {
      return undefined;
    }
  }

  // ---- kernel sessions ----

  private async withRun<T>(runId: string, work: (kernel: Kernel, row: RunRow) => Promise<T> | T): Promise<T> {
    const row = this.knownRun(runId);
    this.busy.set(row.runId, (this.busy.get(row.runId) ?? 0) + 1);
    try {
      const kernel = await this.openKernel(row);
      return await work(kernel, row);
    } finally {
      const remaining = (this.busy.get(row.runId) ?? 1) - 1;
      if (remaining <= 0) this.busy.delete(row.runId);
      else this.busy.set(row.runId, remaining);
    }
  }

  private async openKernel(row: RunRow): Promise<Kernel> {
    const cached = this.kernels.get(row.runId);
    if (cached) {
      // Refresh recency so eviction closes the least recently used idle run.
      this.kernels.delete(row.runId);
      this.kernels.set(row.runId, cached);
      return cached;
    }
    await this.evictIfNeeded();
    const runDir = this.assertRunDirectory(row);
    for (const name of ["kernel.db", "kernel.db-wal", "kernel.db-shm"]) assertRegularOrAbsent(join(runDir, name));
    for (const name of ["artifacts", "bundles"]) assertDirectoryOrAbsent(join(runDir, name));
    mkdirSync(runDir, { recursive: true, mode: 0o700 });
    chmodSync(runDir, 0o700);
    let kernel!: Kernel;
    const review = {
      requestReview: async (request: ReviewTaskRequest) => this.requestReview(request),
      verifyResult: async (signed: SignedReviewResult) => this.verifyReview(signed, () => kernel),
    };
    const pin = this.pin;
    kernel = Kernel.open({
      kernelId: SERVICE_KERNEL_ID,
      stateDir: runDir,
      review,
      reviewerIds: pin ? [pin.kernelId] : [],
      trustDomain: pin?.trustDomain,
      workerSpiffeId: WORKER_PRINCIPAL,
      capabilityPolicy: (request) =>
        (request.capability === "artifact.read" && request.scope === "current-run") ||
        (request.capability === "observation.emit" && request.scope === "own-events"),
    });
    try {
      // Root revocation is authoritative even when this run was cold and its
      // local peer row still looks active. Pairing a fresh reviewer must never
      // make an old globally revoked approval eligible again.
      for (const peer of kernel.store.listPeers()) {
        if (!peer.revokedAt && (this.revokedKernels.has(peer.peerId) || this.revokedFingerprints.has(peer.fingerprint))) {
          kernel.revokeReviewer(peer.peerId);
        }
      }
      if (pin) {
        kernel.pairReviewer({
          peerId: pin.kernelId,
          spiffeId: pin.spiffeId,
          fingerprint: pin.fingerprint,
          roles: [...pin.roles],
          trustDomain: pin.trustDomain,
        });
      }
      kernel.createRun({
        runId: row.runId,
        workerKernelId: WORKER_ID,
        workerIdentity: WORKER_PRINCIPAL,
        roles: ["worker"],
      });
      if (kernel.host.listRegisteredProviders("policy.evaluate.v1").length === 0) {
        const config: ReviewPolicyConfig = {
          milestones: [MILESTONE_ID],
          evidence: [...POLICY_EVIDENCE],
          minFiles: 1,
          ...(pin ? { reviewerTrustDomain: pin.trustDomain } : {}),
        };
        const registration = kernel.registerModule(createReviewPolicyModule(config));
        if (registration.missingRequired.length > 0) {
          throw new ServiceError(
            "E_INTERNAL",
            "the review policy module lacks its required capability grants",
          );
        }
        const activation = await kernel.activateAll("run.start");
        if (activation.failed.length > 0) {
          throw new ServiceError(
            "E_INTERNAL",
            `review policy activation failed: ${activation.failed[0]?.error ?? "unknown"}`,
          );
        }
      }
    } catch (error) {
      await kernel.close().catch(() => undefined);
      throw error;
    }
    this.kernels.set(row.runId, kernel);
    return kernel;
  }

  /** Caps resident kernel sessions; only idle runs are closed, state stays on disk. */
  private async evictIfNeeded(): Promise<void> {
    if (this.kernels.size < MAX_OPEN_KERNELS) return;
    for (const [runId, kernel] of [...this.kernels]) {
      if (this.busy.has(runId)) continue;
      try {
        // Close before dropping the reference: an entry deleted first would
        // strand an unclosed session whose database handles nothing can close
        // again, and the next call for that run would open a second handle on
        // the same kernel database.
        await kernel.close();
      } catch {
        // A session that refused to close stays reachable, so it can still be
        // closed by a later eviction or by close(); try the next idle run.
        continue;
      }
      this.kernels.delete(runId);
      return;
    }
    throw new ServiceError(
      "E_LIMIT",
      `no idle kernel session among the ${this.kernels.size} resident sessions could be closed`,
    );
  }

  private runDirectory(runId: string): string {
    return join(this.stateDir, RUNS_DIR, runId);
  }

  /** Registry-first run lookup; metadata is validated before any open. */
  private knownRun(runId: string): RunRow {
    if (typeof runId !== "string" || !UUID_PATTERN.test(runId)) {
      throw new ServiceError("E_INVALID_ARGS", "runId must be a server-owned run uuid");
    }
    const row = this.registry
      .prepare("SELECT run_id, kernel_dir, created_at, status FROM runs WHERE run_id = ?")
      .get(runId) as Row | undefined;
    if (!row) throw new ServiceError("E_NOT_FOUND", `unknown run ${runId}`);
    const kernelDir = row["kernel_dir"];
    const createdAt = row["created_at"];
    const status = row["status"];
    if (typeof kernelDir !== "string" || kernelDir !== `${RUNS_DIR}/${runId}` ||
        typeof createdAt !== "string" || typeof status !== "string") {
      throw new ServiceError("E_UNSAFE_PATH", `run ${runId} metadata is inconsistent with this state root`);
    }
    return { runId, kernelDir, createdAt, status };
  }

  private assertRunDirectory(row: RunRow): string {
    const runDir = this.runDirectory(row.runId);
    if (!pathIsInside(join(this.stateDir, RUNS_DIR), runDir)) {
      throw new ServiceError("E_UNSAFE_PATH", `run ${row.runId} resolves outside the runs directory`);
    }
    try {
      const stats = lstatSync(runDir);
      if (stats.isSymbolicLink()) {
        throw new ServiceError("E_UNSAFE_PATH", `run ${row.runId} state must not be a symlink`);
      }
      if (!stats.isDirectory()) {
        throw new ServiceError("E_UNSAFE_PATH", `run ${row.runId} state is not a directory`);
      }
      if ((stats.mode & 0o777) !== 0o700) chmodSync(runDir, 0o700);
    } catch (error) {
      if (error instanceof ServiceError) throw error;
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    return runDir;
  }

  private readToken(file: string): string {
    try {
      const stats = lstatSync(file);
      if (!stats.isFile() || stats.isSymbolicLink()) return "";
      return readFileSync(file, "utf8").trim();
    } catch {
      return "";
    }
  }

  private serialize<T>(work: () => Promise<T>): Promise<T> {
    const result = this.queue.then(() => work());
    this.queue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }
}

// ---- state root ----

function bootStateRoot(stateDir: string): void {
  let stats;
  try {
    stats = lstatSync(stateDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    chmodSync(stateDir, 0o700);
    stats = lstatSync(stateDir);
  }
  if (stats.isSymbolicLink()) {
    throw new ServiceError("E_UNSAFE_PATH", "the service state root must not be a symlink");
  }
  if (!stats.isDirectory()) {
    throw new ServiceError("E_UNSAFE_PATH", "the service state root is not a directory");
  }
  const markerPath = join(stateDir, MARKER_FILE);
  let markerExists = false;
  try {
    const marker = lstatSync(markerPath);
    if (marker.isSymbolicLink() || !marker.isFile()) {
      throw new ServiceError("E_UNSAFE_PATH", `the ${MARKER_FILE} marker must be a regular file`);
    }
    markerExists = true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (!markerExists) {
    const entries = readdirSync(stateDir);
    if (entries.length > 0) {
      throw new ServiceError(
        "E_UNSAFE_PATH",
        "refusing to adopt any nonempty state directory without its service marker",
      );
    }
  }
  for (const name of [REGISTRY_FILE, `${REGISTRY_FILE}-wal`, `${REGISTRY_FILE}-shm`, WORKER_TOKEN_FILE, ADMIN_TOKEN_FILE, LOCK_FILE, "connection.json"]) assertRegularOrAbsent(join(stateDir, name));
  assertDirectoryOrAbsent(join(stateDir, RUNS_DIR));
  if (markerExists) readServerId(stateDir); // Validate ownership before changing directory permissions.
  chmodSync(stateDir, 0o700);
  if (!markerExists) {
    writeExclusive(
      markerPath,
      `${JSON.stringify({ serviceProtocol: SERVICE_PROTOCOL, serverId: randomUUID() }, null, 2)}\n`,
      0o600,
    );
  }
}

function readServerId(stateDir: string): string {
  const markerPath = join(stateDir, MARKER_FILE);
  const raw = readFileSync(markerPath, "utf8");
  let serverId: unknown;
  try {
    const marker = JSON.parse(raw) as { serverId?: unknown; serviceProtocol?: unknown };
    if (marker.serviceProtocol !== SERVICE_PROTOCOL) throw new Error("foreign service protocol");
    serverId = marker.serverId;
  } catch {
    throw new ServiceError("E_UNSAFE_PATH", `the ${MARKER_FILE} marker is not readable JSON`);
  }
  if (typeof serverId !== "string" || !UUID_PATTERN.test(serverId)) {
    throw new ServiceError("E_UNSAFE_PATH", `the ${MARKER_FILE} marker has no persistent server id`);
  }
  return serverId;
}

function acquireLock(stateDir: string): string {
  const lockPath = join(stateDir, LOCK_FILE);
  const lease = randomUUID();
  try {
    const handle = openSync(lockPath, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, 0o600);
    try { writeFileSync(handle, `${JSON.stringify({ pid: process.pid, lease, bootedAt: new Date().toISOString() })}\n`); }
    finally { closeSync(handle); }
    return lease;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "EEXIST") {
      throw new ServiceError(
        "E_BUSY",
        `another Self-Kernel service holds ${LOCK_FILE} for this state directory`,
      );
    }
    throw error;
  }
}

function releaseLock(stateDir: string, lease: string): void {
  try {
    const path = join(stateDir, LOCK_FILE), stat = lstatSync(path);
    if (!stat.isFile() || stat.isSymbolicLink()) return;
    const owner = JSON.parse(readFileSync(path, "utf8")) as { pid?: number; lease?: string };
    if (owner.pid !== process.pid || owner.lease !== lease) return;
    rmSync(path, { force: true });
  } catch {
    // best effort during a failed boot
  }
}

function assertRegularOrAbsent(path: string): void {
  try { const stat = lstatSync(path); if (stat.isSymbolicLink() || !stat.isFile()) throw new ServiceError("E_UNSAFE_PATH", "service state files must be regular files, not links"); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
}
function assertDirectoryOrAbsent(path: string): void {
  try { const stat = lstatSync(path); if (stat.isSymbolicLink() || !stat.isDirectory()) throw new ServiceError("E_UNSAFE_PATH", "service state containers must be regular directories, not links"); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
}

function ensureToken(file: string): void {
  try {
    const stats = lstatSync(file);
    if (stats.isSymbolicLink()) {
      throw new ServiceError("E_UNSAFE_PATH", "credential files must not be symlinks");
    }
    if (!stats.isFile()) {
      throw new ServiceError("E_UNSAFE_PATH", "credential files must be regular files");
    }
    const existing = readFileSync(file, "utf8").trim();
    if (!TOKEN_PATTERN.test(existing)) {
      throw new ServiceError("E_UNSAFE_PATH", "an existing credential file is not a service credential");
    }
    chmodSync(file, 0o600);
    return;
  } catch (error) {
    if (error instanceof ServiceError) throw error;
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  writeExclusive(file, `${randomBytes(32).toString("hex")}\n`, 0o600);
}

function writeExclusive(file: string, contents: string, mode: number): void {
  try {
    const handle = openSync(file, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, mode);
    try {
      writeFileSync(handle, contents);
    } finally {
      closeSync(handle);
    }
    chmodSync(file, mode);
  } catch (error) {
    // A racing boot may already have created it; the caller re-reads it.
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
}

function openRegistry(file: string): DatabaseSync {
  const registry = new DatabaseSync(file);
  registry.exec("PRAGMA journal_mode = WAL;");
  registry.exec("PRAGMA synchronous = FULL;");
  registry.exec("PRAGMA foreign_keys = ON;");
  registry.exec(REGISTRY_SCHEMA);
  chmodRegistry(file);
  return registry;
}

function chmodRegistry(file: string): void {
  for (const candidate of [file, `${file}-wal`, `${file}-shm`]) {
    try {
      chmodSync(candidate, 0o600);
    } catch {
      // -wal/-shm may not exist yet; the main file is the one that must be private.
    }
  }
}

function transaction(db: DatabaseSync, work: () => void): void {
  db.exec("BEGIN IMMEDIATE;");
  try {
    work();
    db.exec("COMMIT;");
  } catch (error) {
    db.exec("ROLLBACK;");
    throw error;
  }
}

function loadStoredPin(registry: DatabaseSync): Pin | undefined {
  const row = registry
    .prepare(
      `SELECT kernel_id, spiffe_id, trust_domain, fingerprint, roles_json, public_key_pem, configured_at
       FROM reviewer_pins WHERE revoked_at IS NULL LIMIT 1`,
    )
    .get() as Row | undefined;
  if (!row) return undefined;
  const roles = parseRoles(row["roles_json"]);
  const pin = validatePin({
    kernelId: String(row["kernel_id"]),
    spiffeId: String(row["spiffe_id"]),
    roles,
    publicKeyPem: String(row["public_key_pem"]),
  });
  if (pin.fingerprint !== row["fingerprint"]) {
    throw new ServiceError("E_UNSAFE_PATH", "the stored reviewer pin does not match its recorded key");
  }
  return { ...pin, configuredAt: String(row["configured_at"]) };
}

function loadRevocations(registry: DatabaseSync): {
  fingerprints: Set<string>;
  kernels: Map<string, string>;
} {
  const fingerprints = new Set<string>();
  const kernels = new Map<string, string>();
  for (const row of registry.prepare("SELECT fingerprint, kernel_id, revoked_at FROM revocations").all() as Row[]) {
    if (typeof row["fingerprint"] === "string") fingerprints.add(row["fingerprint"]);
    if (typeof row["kernel_id"] === "string" && typeof row["revoked_at"] === "string") {
      kernels.set(row["kernel_id"], row["revoked_at"]);
    }
  }
  for (const row of registry
    .prepare("SELECT kernel_id, fingerprint, revoked_at FROM reviewer_pins WHERE revoked_at IS NOT NULL")
    .all() as Row[]) {
    if (typeof row["fingerprint"] === "string") fingerprints.add(row["fingerprint"]);
    if (typeof row["kernel_id"] === "string" && typeof row["revoked_at"] === "string") {
      kernels.set(row["kernel_id"], row["revoked_at"]);
    }
  }
  return { fingerprints, kernels };
}

function parseRoles(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.every((role) => typeof role === "string")
      ? (parsed as string[])
      : [];
  } catch {
    return [];
  }
}

// ---- reviewer pin and signature ----

function validatePin(pin: PublicReviewerPin): Omit<Pin, "configuredAt"> {
  const parsed = PublicReviewerPinSchema.safeParse(pin);
  if (!parsed.success) {
    throw new ServiceError(
      "E_INVALID_ARGS",
      `the reviewer pin does not match the public pin schema: ${parsed.error.issues.map((issue) => issue.path.join(".")).join(", ")}`,
    );
  }
  const candidate = parsed.data;
  if (!candidate.publicKeyPem.startsWith("-----BEGIN PUBLIC KEY-----")) {
    throw new ServiceError("E_INVALID_ARGS", "a public SPKI PEM is required for a reviewer pin");
  }
  let key: KeyObject;
  try {
    key = createPublicKey(candidate.publicKeyPem);
  } catch (error) {
    void error;
    throw new ServiceError("E_INVALID_ARGS", "the reviewer public key is not readable");
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new ServiceError("E_INVALID_ARGS", "a reviewer pin requires a P-256 public key");
  }
  const fingerprint = sha256Hex(key.export({ type: "spki", format: "der" }));
  let identity: URL;
  try {
    identity = new URL(candidate.spiffeId);
  } catch (error) {
    void error;
    throw new ServiceError("E_INVALID_ARGS", "the reviewer SPIFFE id is not a valid spiffe URI");
  }
  const trustDomain = identity.hostname;
  if (
    identity.protocol !== "spiffe:" ||
    !trustDomain ||
    identity.port !== "" ||
    identity.pathname !== `/kernel/${candidate.kernelId}` ||
    identity.search !== "" ||
    identity.hash !== "" ||
    identity.username !== "" ||
    identity.password !== "" ||
    !isTrustDomain(trustDomain)
  ) {
    throw new ServiceError(
      "E_INVALID_ARGS",
      "the reviewer SPIFFE id must be spiffe://<trust-domain>/kernel/<kernelId>",
    );
  }
  // Only the canonical spelling may ever reach the registry: a parsed identity is
  // rewritten to spiffe://<trust-domain>/kernel/<kernelId>, so a host case, an
  // authority port or any other variant cannot persist as a second identity that
  // pairing, revocation and signature binding would then compare against.
  const spiffeId = `spiffe://${trustDomain}/kernel/${candidate.kernelId}`;
  if (candidate.spiffeId !== spiffeId) {
    throw new ServiceError(
      "E_INVALID_ARGS",
      `the reviewer SPIFFE id must be exactly ${spiffeId}`,
    );
  }
  const roles = [...new Set(candidate.roles)];
  if (!roles.includes("reviewer")) {
    throw new ServiceError("E_INVALID_ARGS", "a reviewer pin must carry the reviewer role");
  }
  if (roles.some((role) => role === "worker" || role === "implementer")) {
    throw new ServiceError("E_INVALID_ARGS", "a reviewer pin may not carry the worker or implementer role");
  }
  if (candidate.kernelId === WORKER_ID || candidate.kernelId === SERVICE_KERNEL_ID) {
    throw new ServiceError("E_INVALID_ARGS", "a reviewer pin may not name the worker or service identity");
  }
  return {
    kernelId: candidate.kernelId,
    spiffeId,
    trustDomain,
    fingerprint,
    roles: roles.sort(),
    publicKeyPem: candidate.publicKeyPem,
    key,
  };
}

function isTrustDomain(value: string): boolean {
  return (
    value.length <= 253 &&
    value.split(".").every((label) =>
      label.length > 0 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label),
    )
  );
}

/**
 * Restricted ES256 profile: a canonical two-field header whose `kid` is
 * SHA-256(SPKI DER), a raw P-1363 signature, and byte-exact canonical payload.
 * Nothing else in JOSE is accepted, and only the current pin is trusted.
 */
function verifyPinnedReview(pin: Pin, signed: SignedReviewResult): ReviewResultPayload {
  if (!strictSignedReview(signed)) {
    throw new ServiceError("E_INVALID_ARGS", "malformed signed review result");
  }
  if (signed.signature.alg !== "ES256") {
    throw new ServiceError("E_INVALID_ARGS", `unsupported signature algorithm ${signed.signature.alg}`);
  }
  if (signed.signature.kid !== pin.fingerprint) {
    throw new ServiceError("E_UNAUTHORIZED_PEER", "the signing key id does not match the pinned reviewer");
  }
  const parts = signed.signature.jws.split(".");
  if (parts.length !== 3) {
    throw new ServiceError("E_INVALID_ARGS", "a compact JWS with three parts is required");
  }
  const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
  let headerText: string;
  let payloadBytes: Buffer;
  let signature: Buffer;
  try {
    headerText = decodeSegment(headerPart).toString("utf8");
    payloadBytes = decodeSegment(payloadPart);
    signature = decodeSegment(signaturePart);
  } catch (error) {
    void error;
    throw new ServiceError("E_INVALID_ARGS", "the JWS is not canonical base64url");
  }
  if (headerText !== canonicalJson({ alg: "ES256", kid: pin.fingerprint })) {
    throw new ServiceError("E_INVALID_ARGS", "the JWS protected header is not the restricted ES256 header");
  }
  if (signature.length !== 64) {
    throw new ServiceError("E_INVALID_ARGS", "an ES256 signature must be 64 bytes");
  }
  let wirePayload: unknown;
  try {
    wirePayload = JSON.parse(payloadBytes.toString("utf8"));
  } catch (error) {
    void error;
    throw new ServiceError("E_INVALID_ARGS", "the JWS payload is not JSON");
  }
  if (!payloadBytes.equals(Buffer.from(canonicalJson(wirePayload))) ||
      !payloadBytes.equals(Buffer.from(canonicalJson(signed.payload)))) {
    throw new ServiceError("E_INVALID_ARGS", "the signed bytes are not the canonical review payload");
  }
  let verified = false;
  try {
    verified = verifySignature(
      "sha256",
      Buffer.from(`${headerPart}.${payloadPart}`, "utf8"),
      { key: pin.key, dsaEncoding: "ieee-p1363" },
      signature,
    );
  } catch (error) {
    void error;
    throw new ServiceError("E_INVALID_ARGS", "the signature could not be verified against the pin");
  }
  if (!verified) {
    throw new ServiceError("E_UNAUTHORIZED_PEER", "the review signature does not match the pinned key");
  }
  const payload = wirePayload as ReviewResultPayload;
  if (payload.reviewer.kernelId !== pin.kernelId || payload.reviewer.spiffeId !== pin.spiffeId) {
    throw new ServiceError("E_UNAUTHORIZED_PEER", "the signer claimed an identity other than the pin");
  }
  return payload;
}

function strictSignedReview(value: unknown): value is SignedReviewResult {
  if (!isSignedReviewResult(value)) return false;
  const exact = (entry: object, keys: string[]) => Object.keys(entry).length === keys.length && Object.keys(entry).every(key => keys.includes(key));
  return exact(value, ["payload", "signature"]) && exact(value.signature, ["alg", "kid", "jws"])
    && exact(value.payload, ["reviewId", "taskId", "runId", "milestoneId", "snapshotDigest", "attempt", "reviewer", "verdict", "findings", "evidence", "issuedAt", "expiresAt"])
    && exact(value.payload.reviewer, ["kernelId", "spiffeId", "role"])
    && value.payload.findings.every(item => exact(item, ["code", "severity", "message"]))
    && value.payload.evidence.every(item => exact(item, ["label", "digest"]));
}

function decodeSegment(segment: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/u.test(segment)) throw new Error("base64url");
  const decoded = Buffer.from(segment, "base64url");
  if (decoded.toString("base64url") !== segment) throw new Error("non-canonical base64url");
  return decoded;
}

// ---- inline bundles ----

function validateBundle(
  files: Array<{ path: string; content: string }>,
): BundleFile[] {
  if (files.length === 0) {
    throw new ServiceError("E_INVALID_ARGS", "at least one artifact file is required");
  }
  if (files.length > MAX_FILES) {
    throw new ServiceError("E_INVALID_ARGS", `at most ${MAX_FILES} artifact files are allowed`);
  }
  const seen = new Map<string, string>();
  const bundle: BundleFile[] = [];
  let total = 0;
  for (const file of files) {
    const relative = validateRelativePath(file.path);
    const folded = relative.normalize("NFC").toLowerCase();
    const clash = seen.get(folded);
    if (clash !== undefined) {
      throw new ServiceError("E_UNSAFE_PATH", `duplicate artifact path ${file.path}`);
    }
    seen.set(folded, relative);
    const bytes = Buffer.from(file.content, "utf8");
    if (bytes.byteLength > MAX_BUNDLE_BYTES) {
      throw new ServiceError("E_SIZE", `artifact ${relative} exceeds ${MAX_BUNDLE_BYTES} bytes`);
    }
    total += bytes.byteLength;
    if (total > MAX_BUNDLE_BYTES) {
      throw new ServiceError("E_SIZE", `the bundle exceeds ${MAX_BUNDLE_BYTES} bytes in total`);
    }
    bundle.push({ path: relative, bytes });
  }
  for (const { path: relative } of bundle) {
    const segments = relative.split("/");
    let prefix = "";
    for (let index = 0; index < segments.length - 1; index += 1) {
      prefix = prefix === "" ? segments[index]! : `${prefix}/${segments[index]!}`;
      if (seen.has(prefix.normalize("NFC").toLowerCase())) {
        throw new ServiceError("E_UNSAFE_PATH", `artifact path ${relative} collides with a file path`);
      }
    }
  }
  return bundle.sort((left, right) => left.path.localeCompare(right.path));
}

function validateRelativePath(value: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 512) {
    throw new ServiceError("E_INVALID_ARGS", "an artifact path must be a non-empty string");
  }
  if (value.includes("\0")) throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not contain NUL");
  if (value.includes("\\")) throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not contain a backslash");
  if (/[\u0000-\u001f\u007f]/u.test(value)) {
    throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not contain control characters");
  }
  if (isAbsolute(value) || value.startsWith("/")) {
    throw new ServiceError("E_UNSAFE_PATH", "an artifact path must be relative to the bundle");
  }
  if (/^[A-Za-z]:/u.test(value)) {
    throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not contain a drive specifier");
  }
  if (value.endsWith("/")) throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not end in a slash");
  const segments = value.split("/");
  for (const segment of segments) {
    if (segment.length === 0) {
      throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not contain an empty segment");
    }
    if (segment === "." || segment === "..") {
      throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not contain . or .. segments");
    }
    if (segment.length > 255) {
      throw new ServiceError("E_UNSAFE_PATH", "an artifact path segment is too long");
    }
    if (/^[A-Za-z]:$/u.test(segment)) {
      throw new ServiceError("E_UNSAFE_PATH", "an artifact path may not contain a drive specifier");
    }
  }
  const normalized = segments.join("/");
  if (!pathIsInside("/", `/${normalized}`)) {
    throw new ServiceError("E_UNSAFE_PATH", "an artifact path must stay inside the bundle");
  }
  return normalized;
}

function stageBundle(runDirectory: string, bundle: BundleFile[]): string {
  assertDirectoryOrAbsent(join(runDirectory, "bundles"));
  const bundleDir = join(runDirectory, "bundles", `b${randomUUID()}`);
  mkdirSync(bundleDir, { recursive: true, mode: 0o700 });
  try {
    for (const file of bundle) {
      const target = join(bundleDir, ...file.path.split("/"));
      if (!pathIsInside(bundleDir, target)) {
        throw new ServiceError("E_UNSAFE_PATH", `artifact ${file.path} resolves outside the bundle`);
      }
      mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
      const handle = openSync(
        target,
        fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL,
        0o600,
      );
      try {
        writeFileSync(handle, file.bytes);
      } finally {
        closeSync(handle);
      }
    }
  } catch (error) {
    rmSync(bundleDir, { recursive: true, force: true });
    throw error;
  }
  return bundleDir;
}

/** Keeps only the newest service-owned staging bundles; snapshots are durable. */
function pruneStaging(runDirectory: string): void {
  const bundlesDir = join(runDirectory, "bundles");
  let names: string[];
  try {
    names = readdirSync(bundlesDir);
  } catch {
    return;
  }
  const owned: Array<{ path: string; mtimeMs: number }> = [];
  for (const name of names) {
    if (!BUNDLED_TASK_PATTERN.test(name)) continue;
    const candidate = join(bundlesDir, name);
    try {
      const stats = lstatSync(candidate);
      if (!stats.isDirectory() || stats.isSymbolicLink()) continue;
      owned.push({ path: candidate, mtimeMs: stats.mtimeMs });
    } catch {
      continue;
    }
  }
  owned.sort((left, right) => right.mtimeMs - left.mtimeMs);
  for (const stale of owned.slice(MAX_KEPT_STAGING_BUNDLES)) {
    rmSync(stale.path, { recursive: true, force: true });
  }
}

// ---- shared helpers ----

function kernelStoreStatus(kernel: Kernel, runId: string): string {
  return kernel.store.getRun(runId)?.status ?? "unknown";
}

function pathIsInside(parent: string, child: string): boolean {
  const base = resolvePath(parent);
  const target = resolvePath(child);
  const walked = relative(base, target);
  return (
    walked === "" ||
    (!isAbsolute(walked) && walked !== ".." && !walked.startsWith(`..${sep}`))
  );
}

function constantTimeEquals(presented: string, expected: string): boolean {
  const actual = Buffer.from(presented, "utf8");
  const wanted = Buffer.from(expected, "utf8");
  if (actual.byteLength === 0 || wanted.byteLength === 0 || actual.byteLength !== wanted.byteLength) {
    timingSafeEqual(Buffer.alloc(32), Buffer.alloc(32));
    return false;
  }
  return timingSafeEqual(actual, wanted);
}

type StrictToolSchema = { safeParse: (value: unknown) => { success: boolean; data?: unknown; error?: unknown } };

function parseToolArgs(name: ToolName, args: unknown): Record<string, unknown> {
  const schema = ToolInputs[name] as unknown as StrictToolSchema;
  const result = schema.safeParse(args);
  if (!result.success || !result.data || typeof result.data !== "object") {
    throw new ServiceError(
      "E_INVALID_ARGS",
      `${name} arguments do not match the tool schema: ${describeIssues(result.error)}`,
    );
  }
  return result.data as Record<string, unknown>;
}

function describeIssues(error: unknown): string {
  if (error && typeof error === "object" && "issues" in error) {
    const issues = (error as { issues: Array<{ path: PropertyKey[]; message: string }> }).issues;
    return issues
      .slice(0, 4)
      .map((issue) => `${issue.path.join(".") || "<root>"}: ${issue.message}`)
      .join("; ");
  }
  return "unknown schema violation";
}

function cancelled(message: string): ServiceError {
  return new ServiceError("E_CANCELLED", message);
}

function asServiceError(error: unknown): ServiceError {
  if (error instanceof ServiceError) return error;
  if (isKernelError(error)) return new ServiceError(error.code, error.message);
  if (error instanceof SyntaxError) {
    return new ServiceError("E_INVALID_ARGS", "the request contained malformed JSON");
  }
  return new ServiceError("E_INTERNAL", error instanceof Error ? error.message : String(error));
}
