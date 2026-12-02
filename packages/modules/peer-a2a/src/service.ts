import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { X509Certificate } from "node:crypto";
import { dirname, join } from "node:path";
import {
  canonicalJson,
  digestOf,
  isSignedReviewResult,
  sha256Hex,
  type PeerCandidate,
  type PeerConnectionInfo,
  type ReviewEvidenceRef,
  type ReviewFinding,
  type ReviewResultPayload,
  type ReviewTaskAck,
  type ReviewTaskRequest,
  type SignedReviewResult,
  type SnapshotRef,
} from "@self/contracts";
import {
  KernelError,
  newId,
  Semaphore,
  systemClock,
  type ArtifactPort,
  type Clock,
  type ObligationRecord,
  type ReviewPort,
  type Store,
  type VerifiedReview,
  withTimeout,
} from "@self/kernel";
import {
  certificateFingerprint,
  certificateIsValid,
  loadOrCreateIdentity,
  parseSpiffeId,
  signReview,
  verifyReviewSignature,
  type KernelIdentity,
} from "./identity.js";
import {
  peerRequest,
  peerRequestBytes,
  readJsonBody,
  sendBytes,
  sendJson,
  startHttpsServer,
  type AuthenticatedPeer,
  type PeerAuthorizer,
  type RunningServer,
} from "./transport.js";

export interface PairInput {
  peerId: string;
  certPem: string;
  roles: string[];
  endpoint?: string;
  trustDomain?: string;
}

/** Pairing is explicit and out-of-band. Discovery hints never create trust. */
export class PeerRegistry {
  constructor(
    private readonly store: Store,
    private readonly certStore?: PeerCertificateStore,
    private readonly clock: Clock = systemClock,
  ) {}

  pair(input: PairInput): void {
    if (!certificateIsValid(input.certPem)) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "peer certificate is not valid now");
    }
    const spiffeId = parseSpiffeId(input.certPem);
    if (!spiffeId) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "peer certificate has no SPIFFE id");
    }
    const certTrustDomain = spiffeFromParts(spiffeId)?.trustDomain;
    const trustDomain = input.trustDomain ?? certTrustDomain;
    if (!trustDomain || input.trustDomain !== undefined && input.trustDomain !== certTrustDomain) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "trust domain does not match certificate");
    }
    if (spiffeId !== `spiffe://${trustDomain}/kernel/${input.peerId}`) {
      throw new KernelError(
        "E_UNAUTHORIZED_PEER",
        "certificate SPIFFE id does not match the declared peer id and trust domain",
      );
    }
    if (input.roles.length === 0) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "peer must have at least one role");
    }
    const fingerprint = certificateFingerprint(input.certPem);
    if (this.store.isPeerIdentityRetired(input.peerId)) {
      throw new KernelError(
        "E_UNAUTHORIZED_PEER",
        "legacy peer identity retired; provision a fresh kernel identity",
      );
    }
    if (this.store.isPeerFingerprintRevoked(fingerprint)) {
      throw new KernelError(
        "E_UNAUTHORIZED_PEER",
        "revoked peer certificate fingerprints cannot be paired again",
      );
    }
    const existing = this.store.getPeer(input.peerId);
    const active = existing && !existing.revokedAt;
    if (active && existing.fingerprint !== fingerprint) {
      throw new KernelError(
        "E_UNAUTHORIZED_PEER",
        "peer key changed; revoke the old pairing before pairing again",
      );
    }
    const collision = this.store
      .listPeers()
      .find(
        (peer) =>
          peer.fingerprint === fingerprint &&
          peer.peerId !== input.peerId,
      );
    if (collision) {
      throw new KernelError(
        "E_UNAUTHORIZED_PEER",
        `certificate is already paired as ${collision.peerId}`,
      );
    }
    this.store.upsertPeer({
      peerId: input.peerId,
      spiffeId,
      fingerprint,
      roles: [...new Set(input.roles)].sort(),
      trustDomain,
      endpoint: input.endpoint,
      pairedAt: active ? existing.pairedAt : this.clock.nowIso(),
      revokedAt: undefined,
    });
    this.certStore?.put(input.peerId, input.certPem);
  }

  authorize(peer: AuthenticatedPeer): ReturnType<PeerAuthorizer> {
    const record = this.store
      .listPeers()
      .find((candidate) => candidate.fingerprint === peer.fingerprint);
    if (!record) return { ok: false, reason: "unknown peer certificate" };
    if (record.revokedAt) return { ok: false, reason: "peer pairing revoked" };
    if (record.spiffeId !== peer.spiffeId) {
      return { ok: false, reason: "peer SPIFFE id does not match pairing" };
    }
    return { ok: true, peerId: record.peerId, roles: record.roles };
  }

  get(peerId: string) {
    return this.store.getPeer(peerId);
  }

  list() {
    return this.store.listPeers();
  }

  usesStore(store: Store): boolean {
    return this.store === store;
  }

  revoke(peerId: string): void {
    this.store.revokePeer(peerId, this.clock.nowIso());
  }
}

/**
 * Peer records store the certificate for verification. The kernel store schema
 * has no cert column, so the registry keeps certs in a side table.
 */
export class PeerCertificateStore {
  private readonly db: DatabaseSync;

  constructor(path: string) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.db.exec(
      `CREATE TABLE IF NOT EXISTS peer_certs (
         peer_id TEXT PRIMARY KEY,
         cert_pem TEXT NOT NULL
       )`,
    );
  }

  put(peerId: string, certPem: string): void {
    this.db
      .prepare(
        `INSERT INTO peer_certs (peer_id, cert_pem) VALUES (?, ?)
         ON CONFLICT (peer_id) DO UPDATE SET cert_pem = excluded.cert_pem`,
      )
      .run(peerId, certPem);
  }

  get(peerId: string): string | undefined {
    const row = this.db
      .prepare("SELECT cert_pem FROM peer_certs WHERE peer_id = ?")
      .get(peerId) as { cert_pem?: string } | undefined;
    return row?.cert_pem;
  }

  close(): void {
    this.db.close();
  }
}

export interface RemoteTaskRecord {
  taskId: string;
  request: ReviewTaskRequest;
  state: "accepted" | "reviewing" | "completed" | "failed";
  result?: SignedReviewResult;
  error?: string;
  createdAt: string;
  updatedAt: string;
}

/** Reviewer-side task state, independent of the reviewer kernel's own runs. */
export class RemoteTaskStore {
  private readonly db: DatabaseSync;

  constructor(path: string) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.db.exec(
      `CREATE TABLE IF NOT EXISTS remote_tasks (
         task_id TEXT PRIMARY KEY,
         request_json TEXT NOT NULL,
         state TEXT NOT NULL,
         result_json TEXT,
         error TEXT,
         created_at TEXT NOT NULL,
         updated_at TEXT NOT NULL
       )`,
    );
  }

  create(task: ReviewTaskRequest, at: string): { record: RemoteTaskRecord; created: boolean } {
    const existing = this.get(task.taskId);
    if (existing) return { record: existing, created: false };
    this.db
      .prepare(
        `INSERT INTO remote_tasks (task_id, request_json, state, created_at, updated_at)
         VALUES (?, ?, 'accepted', ?, ?)`,
      )
      .run(task.taskId, JSON.stringify(task), at, at);
    return {
      record: {
        taskId: task.taskId,
        request: task,
        state: "accepted",
        createdAt: at,
        updatedAt: at,
      },
      created: true,
    };
  }

  get(taskId: string): RemoteTaskRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM remote_tasks WHERE task_id = ?")
      .get(taskId) as Record<string, unknown> | undefined;
    if (!row) return undefined;
    return {
      taskId: String(row.task_id),
      request: JSON.parse(String(row.request_json)) as ReviewTaskRequest,
      state: row.state as RemoteTaskRecord["state"],
      result:
        row.result_json === null || row.result_json === undefined
          ? undefined
          : (JSON.parse(String(row.result_json)) as SignedReviewResult),
      error: row.error === null ? undefined : String(row.error),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  listIncomplete(): RemoteTaskRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM remote_tasks
         WHERE state IN ('accepted', 'reviewing')
         ORDER BY created_at ASC, task_id ASC`,
      )
      .all() as Record<string, unknown>[];
    return rows.map((row) => ({
      taskId: String(row.task_id),
      request: JSON.parse(String(row.request_json)) as ReviewTaskRequest,
      state: row.state as RemoteTaskRecord["state"],
      result:
        row.result_json === null || row.result_json === undefined
          ? undefined
          : (JSON.parse(String(row.result_json)) as SignedReviewResult),
      error: row.error === null ? undefined : String(row.error),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }));
  }

  /**
   * Moves the task to `state`. `error` mirrors the gate's obligation
   * `lastError` rule: omit it to preserve the stored failure, pass a string to
   * record one, or pass an explicit null to clear it.
   */
  setState(
    taskId: string,
    state: RemoteTaskRecord["state"],
    at: string,
    error?: string | null,
  ): void {
    if (error === undefined) {
      this.db
        .prepare("UPDATE remote_tasks SET state = ?, updated_at = ? WHERE task_id = ?")
        .run(state, at, taskId);
      return;
    }
    this.db
      .prepare("UPDATE remote_tasks SET state = ?, error = ?, updated_at = ? WHERE task_id = ?")
      .run(state, error, at, taskId);
  }

  /**
   * Re-arms a terminally failed task for a fresh attempt with the same task id
   * and request. Only a `failed` row is reopened (the conditional update keeps
   * a racing duplicate from starting the same task twice) and the recorded
   * failure is preserved until the new attempt records its own failure or
   * completes. Nothing durable advances on this transition.
   */
  reopenFailed(taskId: string, at: string): boolean {
    const result = this.db
      .prepare(
        `UPDATE remote_tasks SET state = 'accepted', updated_at = ?
         WHERE task_id = ? AND state = 'failed'`,
      )
      .run(at, taskId);
    return Number(result.changes) > 0;
  }

  setResult(taskId: string, result: SignedReviewResult, at: string): void {
    // Explicit clear: a completed signed result supersedes any recorded
    // failure, so the stale error text never accompanies a `completed` state.
    this.db
      .prepare(
        `UPDATE remote_tasks SET state = 'completed', result_json = ?, error = NULL, updated_at = ?
         WHERE task_id = ?`,
      )
      .run(JSON.stringify(result), at, taskId);
  }

  close(): void {
    this.db.close();
  }
}

export interface ReviewDecision {
  verdict: "approve" | "reject";
  findings: ReviewFinding[];
  evidence: ReviewEvidenceRef[];
}

export type Reviewer = (
  task: ReviewTaskRequest,
  context: {
    reviewer: KernelIdentity;
    registry: PeerRegistry;
    certStore: PeerCertificateStore;
    signal: AbortSignal;
  },
) => Promise<ReviewDecision>;

export interface ReviewerServiceOptions {
  identity: KernelIdentity;
  registry: PeerRegistry;
  certStore: PeerCertificateStore;
  stateDir: string;
  reviewer?: Reviewer;
  clock?: Clock;
  maxBodyBytes?: number;
  maxReviewTtlMs?: number;
  maxConcurrentRequests?: number;
  /**
   * Upper bound on reviewer callbacks executing at the same time, shared by
   * live task admissions and durable recovery. Defaults to 4. Tasks beyond the
   * bound stay durably `accepted` in FIFO order and start when a slot frees or
   * when a successor service recovers them.
   */
  maxConcurrentReviews?: number;
  minVersion?: "TLSv1.2" | "TLSv1.3";
  /** Defaults to loopback. Explicitly configure for a physical-machine run. */
  listenHost?: string;
  listenPort?: number;
  advertiseHost?: string;
}

export interface ReviewerServiceHandle {
  port: number;
  endpoint: string;
  close(): Promise<void>;
  service: A2AReviewerService;
}

/**
 * Reviewer-side A2A endpoint. It accepts authorized review tasks, keeps them in
 * its own task store, and signs a result bound to the task and snapshot.
 */
export class A2AReviewerService {
  private readonly tasks: RemoteTaskStore;
  private readonly clock: Clock;
  private server?: RunningServer;
  private readonly reviewer: Reviewer;
  private readonly maxBodyBytes: number;
  private readonly reviewSlots: Semaphore;
  private readonly closing = new AbortController();
  private closed = false;
  private readonly inflight = new Set<Promise<void>>();
  private readonly reviewControllers = new Set<AbortController>();

  constructor(private readonly options: ReviewerServiceOptions) {
    this.tasks = new RemoteTaskStore(join(options.stateDir, "a2a-tasks.db"));
    this.clock = options.clock ?? systemClock;
    this.reviewer = options.reviewer ?? defaultArtifactReviewer;
    this.maxBodyBytes = options.maxBodyBytes ?? 256 * 1024;
    const maxConcurrentReviews = options.maxConcurrentReviews ?? 4;
    if (!Number.isInteger(maxConcurrentReviews) || maxConcurrentReviews < 1) {
      throw new RangeError("maxConcurrentReviews must be an integer >= 1");
    }
    this.reviewSlots = new Semaphore(maxConcurrentReviews);
  }

  async start(): Promise<ReviewerServiceHandle> {
    const registry = this.options.registry;
    const authorize: PeerAuthorizer = (peer) => {
      const decision = registry.authorize(peer);
      if (!decision.ok) return decision;
      if (!decision.roles.includes("worker") && !decision.roles.includes("reviewer")) {
        return { ok: false, reason: "peer has no worker or reviewer role" };
      }
      return decision;
    };

    const server = await startHttpsServer({
      identity: this.options.identity,
      trustedCertPems: this.trustedCerts(),
      authorize,
      maxBodyBytes: this.maxBodyBytes,
      maxConcurrentRequests: this.options.maxConcurrentRequests,
      minVersion: this.options.minVersion,
      listenHost: this.options.listenHost,
      listenPort: this.options.listenPort,
      handler: async (req, res, peer) => {
        const url = new URL(req.url ?? "/", "https://localhost");
        if (req.method === "GET" && url.pathname === "/a2a/health") {
          sendJson(res, 200, { ok: true, reviewer: this.options.identity.kernelId });
          return;
        }
        if (req.method === "POST" && url.pathname === "/a2a/review") {
          const body = (await readJsonBody(req, this.maxBodyBytes)) as {
            task?: ReviewTaskRequest;
          };
          const task = body?.task;
          if (!task || !isReviewTask(task)) {
            sendJson(res, 400, { error: "malformed review task" });
            return;
          }
          if (
            task.requestedBy.kernelId !== peer.peerId ||
            task.requestedBy.spiffeId !== peer.spiffeId
          ) {
            sendJson(res, 403, { error: "task requester does not match authenticated peer" });
            return;
          }
          if (!peer.roles.includes("worker")) {
            sendJson(res, 403, { error: "peer lacks the worker role" });
            return;
          }
          if (
            task.peerTrustDomain &&
            task.peerTrustDomain !== this.options.identity.trustDomain
          ) {
            sendJson(res, 403, { error: "reviewer trust domain is not permitted" });
            return;
          }
          if (!task.artifactEndpoint || !this.artifactEndpointAllowed(task, peer.peerId)) {
            sendJson(res, 400, {
              error: "artifactEndpoint is not the paired peer endpoint",
            });
            return;
          }
          const maxReviewTtlMs = this.options.maxReviewTtlMs ?? 60 * 60_000;
          if (Date.parse(task.deadlineAt) > Date.now() + maxReviewTtlMs) {
            sendJson(res, 413, { error: "review deadline exceeds the service budget" });
            return;
          }
          const created = this.tasks.create(task, this.clock.nowIso());
          if (
            !created.created &&
            canonicalJson(created.record.request) !== canonicalJson(task)
          ) {
            sendJson(res, 409, { error: "task id already exists with different content" });
            return;
          }
          let ackReason: string | undefined;
          if (created.created) {
            this.scheduleReview(created.record);
          } else if (created.record.state === "failed") {
            // A duplicate of a terminally failed task must never ack work that
            // can no longer run. Re-arm the durable record and start a fresh
            // attempt under the same task id, so the honest ack is backed by
            // real scheduled work. Nothing durable advances on this failure:
            // the fresh attempt ends in a bound result or a new recorded
            // failure (immediately so if the deadline already passed).
            if (Date.parse(task.deadlineAt) <= Date.now()) {
              sendJson(res, 410, { error: "failed review task expired; propose a fresh attempt" });
              return;
            }
            const reopened = this.tasks.reopenFailed(
              created.record.taskId,
              this.clock.nowIso(),
            );
            if (reopened) {
              this.scheduleReview({
                ...created.record,
                state: "accepted",
                error: undefined,
              });
              ackReason = "failed task reopened for a fresh attempt";
            }
          }
          const ack: ReviewTaskAck = {
            taskId: task.taskId,
            accepted: true,
            reason: ackReason,
            reviewer: {
              kernelId: this.options.identity.kernelId,
              spiffeId: this.options.identity.spiffeId,
              role: "reviewer",
            },
          };
          sendJson(res, 202, ack);
          return;
        }
        if (req.method === "GET" && url.pathname.startsWith("/a2a/review/")) {
          const taskId = decodeURIComponent(url.pathname.slice("/a2a/review/".length));
          const task = this.tasks.get(taskId);
          if (!task) {
            sendJson(res, 404, { error: "unknown task" });
            return;
          }
          if (task.request.taskId && task.request.requestedBy.kernelId !== peer.peerId) {
            sendJson(res, 403, { error: "not the task requester" });
            return;
          }
          sendJson(res, 200, {
            taskId: task.taskId,
            state: task.state,
            result: task.result,
            error: task.error,
          });
          return;
        }
        sendJson(res, 404, { error: "not found" });
      },
    });
    this.server = server;
    // Recovery shares the review-slot bound with live admissions. Tasks beyond
    // the bound stay durably accepted and start FIFO as slots free, or again
    // after a crash because the durable record was never lost.
    for (const pending of this.tasks.listIncomplete()) {
      this.scheduleReview(pending);
    }
    return {
      port: server.port,
      endpoint: advertisedEndpoint(
        server.port,
        this.options.advertiseHost,
        this.options.listenHost,
      ),
      service: this,
      close: async () => {
        this.closed = true;
        // Wake queued starts so they stop without touching task state; their
        // durable accepted/reviewing records resume in a successor service.
        this.closing.abort(new KernelError("E_CANCELLED", "reviewer service is closing"));
        for (const controller of this.reviewControllers) {
          controller.abort(new KernelError("E_CANCELLED", "reviewer service is closing"));
        }
        await server.close(); // stop accepting tasks; interrupted tasks stay durable
        // Do not wait for an uncooperative reviewer callback. In-flight work
        // observes `closed` before any state write; a successor service resumes
        // the persisted accepted/reviewing task after restart.
        this.tasks.close();
      },
    };
  }

  /**
   * Runs the task once a review slot is free, bounding reviewer callback work
   * across live admissions and durable recovery. The durable record is already
   * `accepted` when this is called, so a queued task is never lost: it starts
   * in this process when a slot frees, or in a successor service after a
   * restart. A timed-out callback still holds its slot until it settles. A
   * callback that ignores cancellation can reduce capacity, but can't leave a
   * durable approval or allow active work to exceed the configured limit.
   */
  private scheduleReview(record: RemoteTaskRecord): void {
    this.track(this.runWhenSlotFree(record));
  }

  private async runWhenSlotFree(record: RemoteTaskRecord): Promise<void> {
    let release: (() => void) | undefined;
    try {
      release = await this.reviewSlots.acquire(this.closing.signal);
    } catch {
      return; // closing: the durable task stays incomplete for recovery
    }
    let callback: Promise<ReviewDecision> | undefined;
    try {
      if (this.closed) return; // durable record resumes after restart
      await this.runTask(record, (work) => { callback = work; });
    } finally {
      await callback?.catch(() => undefined);
      release();
    }
  }

  private track(task: Promise<void>): void {
    this.inflight.add(task);
    const remove = () => { this.inflight.delete(task); };
    void task.then(remove, remove);
  }

  /** Re-reads the pinned trust bundle after pairing or revocation. */
  reloadTrust(): void {
    this.server?.reloadTrust(this.trustedCerts());
  }

  private artifactEndpointAllowed(task: ReviewTaskRequest, peerId: string): boolean {
    if (!task.artifactEndpoint) return false;
    const pairedEndpoint = this.options.registry.get(peerId)?.endpoint;
    if (pairedEndpoint) return sameOrigin(task.artifactEndpoint, pairedEndpoint);
    // Backward-compatible local profile only. A physical-machine pairing must
    // record the worker's artifact endpoint; otherwise arbitrary remote SSRF
    // destinations are never accepted.
    return isLoopbackHttps(task.artifactEndpoint);
  }

  private trustedCerts(): string[] {
    return this.options.registry
      .list()
      .filter((peer) => !peer.revokedAt)
      .map((peer) => this.options.certStore.get(peer.peerId))
      .filter((pem): pem is string => typeof pem === "string" && pem.length > 0);
  }

  private async runTask(record: RemoteTaskRecord, trackCallback: (work: Promise<ReviewDecision>) => void): Promise<void> {
    if (this.closed) return;
    const at = this.clock.nowIso();
    this.tasks.setState(record.taskId, "reviewing", at);
    let controller: AbortController | undefined;
    try {
      const remainingMs = Date.parse(record.request.deadlineAt) - Date.now();
      if (remainingMs <= 0) {
        throw new KernelError("E_TIMEOUT", "review task deadline passed before execution");
      }
      const activeController = new AbortController();
      controller = activeController;
      this.reviewControllers.add(activeController);
      const cancelTimer = setTimeout(
        () => activeController.abort(new KernelError("E_TIMEOUT", "review task deadline")),
        remainingMs,
      );
      cancelTimer.unref();
      let decision: ReviewDecision;
      try {
        const work = Promise.resolve().then(() => this.reviewer(record.request, {
            reviewer: this.options.identity,
            registry: this.options.registry,
            certStore: this.options.certStore,
            signal: activeController.signal,
          }));
        trackCallback(work);
        decision = await withTimeout(
          work,
          remainingMs,
          activeController.signal,
          `review task ${record.taskId}`,
        );
      } finally {
        clearTimeout(cancelTimer);
      }
      const payload: ReviewResultPayload = {
        reviewId: newId("rev"),
        taskId: record.request.taskId,
        runId: record.request.runId,
        milestoneId: record.request.milestoneId,
        snapshotDigest: record.request.snapshotDigest,
        attempt: record.request.attempt,
        reviewer: {
          kernelId: this.options.identity.kernelId,
          spiffeId: this.options.identity.spiffeId,
          role: "reviewer",
        },
        verdict: decision.verdict,
        findings: decision.findings,
        evidence: decision.evidence,
        issuedAt: this.clock.nowIso(),
        expiresAt: new Date(
          Math.min(
            Date.parse(record.request.deadlineAt),
            Date.now() + 10 * 60_000,
          ),
        ).toISOString(),
      };
      const signed = await signReview(this.options.identity, payload);
      if (this.closed) return;
      this.tasks.setResult(record.taskId, signed, this.clock.nowIso());
    } catch (error) {
      if (this.closed) return;
      this.tasks.setState(
        record.taskId,
        "failed",
        this.clock.nowIso(),
        error instanceof Error ? error.message : String(error),
      );
    } finally {
      if (controller) this.reviewControllers.delete(controller);
    }
  }
}

export interface PeerServiceOptions {
  identity: KernelIdentity;
  registry: PeerRegistry;
  certStore: PeerCertificateStore;
  artifacts: ArtifactPort;
  /** Used to map a task id back to the reviewer it was dispatched to. */
  store: Store;
  reviewerId?: string;
  discoveryHintsPath?: string;
  clock?: Clock;
  requestTimeoutMs?: number;
  maxResponseBytes?: number;
  maxConcurrentRequests?: number;
  listenHost?: string;
  listenPort?: number;
  advertiseHost?: string;
}

/**
 * Worker-side peer service. It serves artifacts over mTLS, dispatches review
 * tasks, and verifies signed results against pinned peer certificates.
 */
export class A2APeerService implements ReviewPort {
  private server?: RunningServer;
  private readonly clock: Clock;
  private readonly authorizedArtifacts = new Map<
    string,
    {
      snapshotDigest: string;
      reviewerId: string;
      deadlineAt: string;
    }
  >();

  constructor(private readonly options: PeerServiceOptions) {
    if (!options.registry.usesStore(options.store)) {
      throw new KernelError(
        "E_PROTOCOL",
        "worker peer registry and kernel gate must use the same durable store",
      );
    }
    this.clock = options.clock ?? systemClock;
  }

  async start(): Promise<{ port: number; endpoint: string }> {
    const { identity, registry, artifacts } = this.options;
    const server = await startHttpsServer({
      identity,
      trustedCertPems: this.trustedCerts(),
      listenHost: this.options.listenHost,
      listenPort: this.options.listenPort,
      maxConcurrentRequests: this.options.maxConcurrentRequests,
      authorize: (peer) => {
        const decision = registry.authorize(peer);
        if (!decision.ok) return decision;
        if (!decision.roles.includes("reviewer")) {
          return { ok: false, reason: "only paired reviewers may read artifacts" };
        }
        return decision;
      },
      handler: async (req, res, peer) => {
        const url = new URL(req.url ?? "/", "https://localhost");
        if (req.method !== "GET") {
          sendJson(res, 405, { error: "method not allowed" });
          return;
        }
        const match = /^\/a2a\/artifacts\/([0-9a-f]{64})\/(manifest|file)$/.exec(
          url.pathname,
        );
        if (!match) {
          sendJson(res, 404, { error: "not found" });
          return;
        }
        const digest = match[1]!;
        const snapshot = artifacts.getSnapshot(digest);
        if (!snapshot) {
          sendJson(res, 404, { error: "unknown snapshot" });
          return;
        }
        const taskId = url.searchParams.get("taskId");
        if (!taskId) {
          sendJson(res, 400, { error: "taskId is required for artifact access" });
          return;
        }
        const assignment = this.artifactAssignment(digest, peer.peerId, taskId);
        if (!assignment) {
          sendJson(res, 403, { error: "snapshot is not assigned to this reviewer" });
          return;
        }
        if (match[2] === "manifest") {
          sendJson(res, 200, {
            ...snapshot,
            runId: assignment.runId,
            milestoneId: assignment.milestoneId,
          });
          return;
        }
        const path = url.searchParams.get("path");
        if (!path) {
          sendJson(res, 400, { error: "path is required" });
          return;
        }
        try {
          const bytes = await artifacts.readFile(digest, path);
          sendBytes(res, 200, bytes);
        } catch {
          sendJson(res, 404, { error: "artifact not found or digest mismatch" });
        }
      },
    });
    this.server = server;
    return {
      port: server.port,
      endpoint: advertisedEndpoint(
        server.port,
        this.options.advertiseHost,
        this.options.listenHost,
      ),
    };
  }

  get endpoint(): string | undefined {
    return this.server
      ? advertisedEndpoint(
          this.server.port,
          this.options.advertiseHost,
          this.options.listenHost,
        )
      : undefined;
  }

  /** Re-reads the pinned trust bundle after pairing or revocation. */
  reloadTrust(): void {
    this.server?.reloadTrust(this.trustedCerts());
  }

  private artifactAssignment(
    digest: string,
    reviewerId: string,
    taskId: string,
  ): ObligationRecord | undefined {
    const now = this.clock.now().getTime();
    for (const [temporaryTaskId, temporary] of this.authorizedArtifacts) {
      if (Date.parse(temporary.deadlineAt) <= now) {
        this.authorizedArtifacts.delete(temporaryTaskId);
      }
    }
    const obligation = this.options.store.getObligationByTaskId(taskId);
    if (!obligation || obligation.snapshotDigest !== digest ||
        Date.parse(obligation.deadlineAt) <= now ||
        this.options.store.getRun(obligation.runId)?.status !== "blocked") {
      return undefined;
    }
    if (obligation.state === "dispatched" && obligation.reviewerKernelId === reviewerId) {
      return obligation;
    }
    const temporary = this.authorizedArtifacts.get(taskId);
    if (
      (obligation.state === "pending" || obligation.state === "dispatch_failed") &&
      temporary?.snapshotDigest === digest && temporary.reviewerId === reviewerId
    ) return obligation;
    return undefined;
  }

  private trustedCerts(): string[] {
    return this.options.registry
      .list()
      .filter((peer) => !peer.revokedAt)
      .map((peer) => this.options.certStore.get(peer.peerId))
      .filter((pem): pem is string => typeof pem === "string" && pem.length > 0);
  }

  async requestReview(
    request: ReviewTaskRequest,
    options: { allowedReviewerIds?: readonly string[] } = {},
  ): Promise<ReviewTaskAck> {
    const peer = this.selectReviewer(request.peerTrustDomain, options.allowedReviewerIds);
    if (!peer.endpoint) {
      throw new KernelError(
        "E_UNAUTHORIZED_PEER",
        `reviewer ${peer.peerId} has no paired endpoint`,
      );
    }
    const certPem = this.options.certStore.get(peer.peerId);
    if (!certPem) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer certificate missing");
    }
    const endpoint = this.endpoint;
    if (!endpoint) {
      throw new KernelError("E_PROTOCOL", "artifact server is not started");
    }
    // Authorize only this selected reviewer for this task's snapshot before the
    // remote side starts reading. The durable obligation supplies the same
    // scope after restart once the acknowledgement is persisted.
    this.authorizedArtifacts.set(request.taskId, {
      snapshotDigest: request.snapshotDigest,
      reviewerId: peer.peerId,
      deadlineAt: request.deadlineAt,
    });
    let response: Awaited<ReturnType<typeof peerRequest>>;
    try {
      response = await peerRequest({
        identity: this.options.identity,
        peerCertPem: certPem,
        peerFingerprint: peer.fingerprint,
        url: `${peer.endpoint.replace(/\/+$/, "")}/a2a/review`,
        method: "POST",
        body: { task: { ...request, artifactEndpoint: endpoint } },
        timeoutMs: this.options.requestTimeoutMs ?? 10_000,
        maxResponseBytes: this.options.maxResponseBytes ?? 256 * 1024,
      });
    } catch (error) {
      this.authorizedArtifacts.delete(request.taskId);
      throw error;
    }
    if (response.status !== 202 && response.status !== 200) {
      this.authorizedArtifacts.delete(request.taskId);
      throw new KernelError(
        "E_DENIED",
        `reviewer rejected task with status ${response.status}`,
      );
    }
    const ack = response.json as ReviewTaskAck;
    if (!ack || ack.taskId !== request.taskId || !ack.accepted) {
      this.authorizedArtifacts.delete(request.taskId);
      throw new KernelError("E_INVALID_RESULT", "reviewer returned an invalid ack");
    }
    if (
      ack.reviewer.kernelId !== peer.peerId ||
      ack.reviewer.spiffeId !== peer.spiffeId ||
      ack.reviewer.role !== "reviewer"
    ) {
      this.authorizedArtifacts.delete(request.taskId);
      throw new KernelError("E_INVALID_RESULT", "ack reviewer does not match the paired peer");
    }
    return ack;
  }

  /**
   * Poll the reviewer that accepted the task for its signed result and verify it
   * against the pinned peer certificate before returning it. Returns undefined
   * while the review is still in flight.
   */
  async pollResult(
    taskId: string,
    timeoutMs = this.options.requestTimeoutMs ?? 10_000,
  ): Promise<SignedReviewResult | undefined> {
    const obligation = this.options.store.getObligationByTaskId(taskId);
    const reviewerId = obligation?.reviewerKernelId ?? this.options.reviewerId;
    if (!reviewerId) {
      throw new KernelError("E_INVALID_RESULT", `unknown review task ${taskId}`);
    }
    const peer = this.options.registry.get(reviewerId);
    if (!peer || peer.revokedAt || !peer.endpoint) {
      throw new KernelError("E_UNAUTHORIZED_PEER", `reviewer ${reviewerId} unavailable`);
    }
    const certPem = this.options.certStore.get(reviewerId);
    if (!certPem) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer certificate missing");
    }
    const response = await peerRequest({
      identity: this.options.identity,
      peerCertPem: certPem,
      peerFingerprint: peer.fingerprint,
      url: `${peer.endpoint.replace(/\/+$/, "")}/a2a/review/${encodeURIComponent(taskId)}`,
      method: "GET",
      timeoutMs,
      maxResponseBytes: this.options.maxResponseBytes ?? 256 * 1024,
    });
    if (response.status === 404) return undefined;
    if (response.status !== 200) {
      throw new KernelError("E_DENIED", `reviewer poll status ${response.status}`);
    }
    const body = response.json as {
      state?: string;
      result?: SignedReviewResult;
      error?: string;
    };
    if (body?.state === "failed") {
      this.options.store.transaction(() => {
        const assigned = this.options.store.getObligationByTaskId(taskId);
        if (assigned?.state === "dispatched" && assigned.reviewerKernelId === reviewerId &&
          this.options.store.getRun(assigned.runId)?.status === "blocked") {
          this.options.store.updateObligation(assigned.id, { state: "dispatch_failed", lastError: "reviewer reported a failed task" });
        }
      });
      throw new KernelError(
        "E_DENIED",
        `review failed: ${body.error ?? "reviewer did not report a reason"}`,
      );
    }
    if (!body?.result) return undefined;
    await this.verifyResult(body.result);
    return body.result;
  }

  async waitForResult(
    taskId: string,
    options: { timeoutMs?: number; intervalMs?: number } = {},
  ): Promise<SignedReviewResult> {
    const timeoutMs = options.timeoutMs ?? 15_000;
    const intervalMs = options.intervalMs ?? 50;
    const deadline = Date.now() + timeoutMs;
    let lastTransportError: unknown;
    while (Date.now() < deadline) {
      try {
        const result = await this.pollResult(
          taskId,
          Math.max(1, Math.min(deadline - Date.now(), this.options.requestTimeoutMs ?? 10_000)),
        );
        if (result) return result;
      } catch (error) {
        // A restarted/temporarily disconnected reviewer produces raw transport
        // errors. Retry those until the absolute wait budget. Authenticated or
        // cryptographic KernelError failures are permanent and propagate now.
        if (error instanceof KernelError) throw error;
        lastTransportError = error;
      }
      const remaining = deadline - Date.now();
      if (remaining > 0) {
        await new Promise((resolve) => setTimeout(resolve, Math.min(intervalMs, remaining)));
      }
    }
    throw new KernelError("E_TIMEOUT", `review task ${taskId} produced no result`, {
      cause: lastTransportError,
    });
  }

  async verifyResult(signed: SignedReviewResult): Promise<VerifiedReview> {
    if (!isSignedReviewResult(signed)) {
      throw new KernelError("E_INVALID_RESULT", "malformed signed review result");
    }
    const reviewerId = signed.payload.reviewer.kernelId;
    const peer = this.options.registry.get(reviewerId);
    if (!peer) {
      throw new KernelError("E_UNAUTHORIZED_PEER", `unknown reviewer ${reviewerId}`);
    }
    if (peer.revokedAt) {
      throw new KernelError("E_UNAUTHORIZED_PEER", `reviewer ${reviewerId} is revoked`);
    }
    if (signed.signature.kid !== peer.fingerprint) {
      throw new KernelError("E_INVALID_RESULT", "signature key id does not match pairing");
    }
    const certPem = this.options.certStore.get(reviewerId);
    if (!certPem) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer certificate missing");
    }
    if (!certificateIsValid(certPem) || certificateFingerprint(certPem) !== peer.fingerprint) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer certificate is invalid or was replaced");
    }
    const publicKeyPem = new X509Certificate(certPem)
      .publicKey.export({ type: "spki", format: "pem" })
      .toString();
    let payload: ReviewResultPayload;
    try {
      payload = await verifyReviewSignature(publicKeyPem, signed);
    } catch (error) {
      throw new KernelError("E_INVALID_RESULT", "signed review verification failed", {
        cause: error,
      });
    }
    if (payload.reviewer.spiffeId !== peer.spiffeId) {
      throw new KernelError("E_INVALID_RESULT", "reviewer SPIFFE id does not match pairing");
    }
    return { payload, reviewer: peer };
  }

  async discover(): Promise<PeerCandidate[]> {
    const path = this.options.discoveryHintsPath;
    if (!path) return [];
    try {
      const raw = await readFile(path, "utf8");
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) return [];
      return parsed
        .filter(
          (item): item is Record<string, unknown> =>
            !!item && typeof item === "object",
        )
        .filter(
          (item) =>
            typeof item.peerId === "string" &&
            typeof item.endpoint === "string" &&
            typeof item.spiffeId === "string" &&
            item.endpoint.startsWith("https://"),
        )
        .map((item) => ({
          peerId: item.peerId as string,
          endpoint: item.endpoint as string,
          spiffeId: item.spiffeId as string,
          source: "hint" as const,
          trusted: false as const,
        }));
    } catch {
      return [];
    }
  }

  async connect(peerId: string): Promise<PeerConnectionInfo> {
    const peer = this.options.registry.get(peerId);
    if (!peer || peer.revokedAt) {
      throw new KernelError("E_UNAUTHORIZED_PEER", `peer ${peerId} is not paired`);
    }
    if (!peer.endpoint) {
      throw new KernelError("E_UNAUTHORIZED_PEER", `peer ${peerId} has no endpoint`);
    }
    return {
      peerId: peer.peerId,
      spiffeId: peer.spiffeId,
      endpoint: peer.endpoint,
      roles: peer.roles,
      trustDomain: peer.trustDomain,
    };
  }

  async close(): Promise<void> {
    this.authorizedArtifacts.clear();
    await this.server?.close();
  }

  private selectReviewer(requiredTrustDomain?: string, allowedReviewerIds?: readonly string[]) {
    if (this.options.reviewerId) {
      const peer = this.options.registry.get(this.options.reviewerId);
      if (!peer || peer.revokedAt ||
          (allowedReviewerIds && !allowedReviewerIds.includes(peer.peerId))) {
        throw new KernelError(
          "E_UNAUTHORIZED_PEER",
          `configured reviewer ${this.options.reviewerId} is not paired`,
        );
      }
      if (
        requiredTrustDomain &&
        peer.trustDomain !== requiredTrustDomain
      ) {
        throw new KernelError(
          "E_UNAUTHORIZED_PEER",
          `configured reviewer is not in trust domain ${requiredTrustDomain}`,
        );
      }
      if (
        !peer.roles.includes("reviewer") ||
        peer.roles.includes("worker")
      ) {
        throw new KernelError(
          "E_UNAUTHORIZED_PEER",
          "configured peer is not an independent reviewer",
        );
      }
      return peer;
    }
    const candidate = this.options.registry
      .list()
      .find(
        (peer) =>
          !peer.revokedAt &&
          peer.roles.includes("reviewer") &&
          !peer.roles.includes("worker") &&
          (!allowedReviewerIds || allowedReviewerIds.includes(peer.peerId)) &&
          (!requiredTrustDomain || peer.trustDomain === requiredTrustDomain),
      );
    if (!candidate) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "no paired reviewer available");
    }
    return candidate;
  }
}

/**
 * Deterministic procedural reviewer used by the demo. It proves that a result is
 * bound to the snapshot and that required evidence exists; it does not claim to
 * assess semantic quality.
 */
export const defaultArtifactReviewer: Reviewer = async (task, context) => {
  const peer = context.registry.get(task.requestedBy.kernelId);
  if (!peer) {
    return {
      verdict: "reject",
      findings: [
        {
          code: "unknown_requester",
          severity: "blocking",
          message: "requesting worker is not paired",
        },
      ],
      evidence: [],
    };
  }
  if (!task.artifactEndpoint) {
    return {
      verdict: "reject",
      findings: [
        {
          code: "missing_artifact_endpoint",
          severity: "blocking",
          message: "no authenticated artifact endpoint supplied",
        },
      ],
      evidence: [],
    };
  }
  const resolvedCert = context.certStore.get(peer.peerId);
  if (!resolvedCert) {
    return {
      verdict: "reject",
      findings: [
        {
          code: "missing_requester_certificate",
          severity: "blocking",
          message: "cannot authenticate artifact retrieval",
        },
      ],
      evidence: [],
    };
  }

  let snapshot: SnapshotRef;
  try {
    const response = await peerRequest({
      identity: context.reviewer,
      peerCertPem: resolvedCert,
      peerFingerprint: peer.fingerprint,
      url: `${task.artifactEndpoint.replace(/\/+$/, "")}/a2a/artifacts/${task.snapshotDigest}/manifest?taskId=${encodeURIComponent(task.taskId)}`,
      timeoutMs: 5000,
      maxResponseBytes: 256 * 1024,
      signal: context.signal,
    });
    if (response.status !== 200) throw new Error(`artifact fetch status ${response.status}`);
    snapshot = response.json as SnapshotRef;
  } catch (error) {
    return {
      verdict: "reject",
      findings: [
        {
          code: "artifact_unavailable",
          severity: "blocking",
          message: error instanceof Error ? error.message : String(error),
        },
      ],
      evidence: [],
    };
  }

  const findings: ReviewFinding[] = [];
  const evidence: ReviewEvidenceRef[] = [];
  if (
    !snapshot || !Array.isArray(snapshot.files) ||
    snapshot.digest !== task.snapshotDigest ||
    digestOf({ files: snapshot.files }) !== task.snapshotDigest ||
    snapshot.runId !== task.runId ||
    snapshot.milestoneId !== task.milestoneId
  ) {
    findings.push({
      code: "snapshot_binding_mismatch",
      severity: "blocking",
      message: "fetched manifest is not bound to the task run, milestone and digest",
    });
    return { verdict: "reject", findings, evidence };
  }
  evidence.push({ label: "snapshot-digest", digest: snapshot.digest });

  for (const label of task.evidence) {
    if (label === "snapshot-digest") continue;
    const match = snapshot.files.find((file) => file.path.includes(label));
    if (!match) {
      findings.push({
        code: "missing_evidence",
        severity: "blocking",
        message: `required evidence "${label}" is not present in the snapshot`,
      });
      continue;
    }
    try {
      const fetched = await peerRequestBytes({
        identity: context.reviewer,
        peerCertPem: resolvedCert,
        peerFingerprint: peer.fingerprint,
        url: `${task.artifactEndpoint.replace(/\/+$/, "")}/a2a/artifacts/${task.snapshotDigest}/file?taskId=${encodeURIComponent(task.taskId)}&path=${encodeURIComponent(match.path)}`,
        timeoutMs: 5000,
        maxResponseBytes: 8 * 1024 * 1024,
        signal: context.signal,
      });
      if (fetched.status !== 200 || sha256Hex(fetched.body) !== match.sha256) {
        findings.push({
          code: "evidence_digest_mismatch",
          severity: "blocking",
          message: `evidence "${label}" does not match its recorded digest`,
        });
        continue;
      }
      evidence.push({ label, digest: match.sha256 });
    } catch (error) {
      findings.push({
        code: "evidence_unavailable",
        severity: "blocking",
        message: `could not fetch evidence "${label}": ${
          error instanceof Error ? error.message : String(error)
        }`,
      });
    }
  }

  const rejectMarker = snapshot.files.find((file) =>
    file.path.toLowerCase().includes("review_reject"),
  );
  if (rejectMarker) {
    findings.push({
      code: "reject_marker",
      severity: "blocking",
      message: `snapshot contains ${rejectMarker.path}`,
    });
  }

  return {
    verdict: findings.some((finding) => finding.severity === "blocking")
      ? "reject"
      : "approve",
    findings,
    evidence,
  };
};

function advertisedEndpoint(
  port: number,
  advertiseHost?: string,
  listenHost?: string,
): string {
  const candidate = advertiseHost ?? listenHost ?? "127.0.0.1";
  const host = ["0.0.0.0", "::"].includes(candidate) ? "127.0.0.1" : candidate;
  return `https://${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}`;
}

function sameOrigin(left: string, right: string): boolean {
  try {
    const a = new URL(left);
    const b = new URL(right);
    return a.protocol === "https:" && a.origin === b.origin;
  } catch {
    return false;
  }
}

function isReviewTask(value: unknown): value is ReviewTaskRequest {
  if (!value || typeof value !== "object") return false;
  const task = value as Record<string, unknown>;
  return (
    typeof task.taskId === "string" &&
    typeof task.runId === "string" &&
    typeof task.milestoneId === "string" &&
    /^[0-9a-f]{64}$/.test(String(task.snapshotDigest)) &&
    typeof task.attempt === "number" &&
    Number.isInteger(task.attempt) &&
    task.attempt >= 1 &&
    Array.isArray(task.evidence) &&
    task.evidence.every((item) => typeof item === "string") &&
    !!task.requestedBy &&
    typeof (task.requestedBy as Record<string, unknown>).kernelId === "string" &&
    typeof (task.requestedBy as Record<string, unknown>).spiffeId === "string" &&
    typeof task.deadlineAt === "string" &&
    Number.isFinite(Date.parse(task.deadlineAt)) &&
    (task.peerTrustDomain === undefined ||
      typeof task.peerTrustDomain === "string")
  );
}

function isLoopbackHttps(value: string): boolean {
  try {
    const url = new URL(value);
    const host = url.hostname.replace(/^\[(.*)\]$/, "$1");
    return (
      url.protocol === "https:" &&
      ["127.0.0.1", "localhost", "::1"].includes(host)
    );
  } catch {
    return false;
  }
}

function spiffeFromParts(
  spiffeId: string,
): { trustDomain: string; path: string } | undefined {
  const match = /^spiffe:\/\/([^/]+)(\/.*)?$/.exec(spiffeId);
  if (!match) return undefined;
  return { trustDomain: match[1]!, path: match[2] ?? "" };
}

export async function createPeerIdentity(
  options: Parameters<typeof loadOrCreateIdentity>[0],
): Promise<KernelIdentity> {
  return loadOrCreateIdentity(options);
}
