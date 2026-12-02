import { DatabaseSync, type StatementSync } from "node:sqlite";
import type { SnapshotRef } from "@self/contracts";

export type RunStatus =
  | "active"
  | "blocked"
  | "completed"
  | "cancelled"
  | "failed";

export type MilestoneState =
  | "proposed"
  | "awaiting_review"
  | "approved"
  | "rejected"
  | "advanced"
  | "denied";

export type ObligationState =
  | "pending"
  | "dispatched"
  | "satisfied"
  | "rejected"
  | "expired"
  | "dispatch_failed";

export type ExtensionState = "registered" | "active" | "failed" | "stopped";

export interface RunRecord {
  runId: string;
  status: RunStatus;
  workerKernelId: string;
  workerIdentity: string;
  workerRoles: string[];
  createdAt: string;
  updatedAt: string;
  data: Record<string, unknown>;
}

export interface MilestoneRecord {
  runId: string;
  milestoneId: string;
  state: MilestoneState;
  snapshotDigest: string | null;
  attempt: number;
  updatedAt: string;
}

export interface ObligationRecord {
  id: string;
  runId: string;
  milestoneId: string;
  snapshotDigest: string;
  attempt: number;
  policyId: string;
  kind: string;
  state: ObligationState;
  requiredCount: number;
  excludeRoles: string[];
  evidence: string[];
  peerTrustDomain?: string;
  idempotencyKey: string;
  createdAt: string;
  deadlineAt: string;
  taskId?: string;
  reviewerKernelId?: string;
  lastError?: string;
}

export interface ApprovalRecord {
  id: string;
  obligationId: string;
  reviewId: string;
  runId: string;
  milestoneId: string;
  snapshotDigest: string;
  attempt: number;
  reviewerId: string;
  reviewerSpiffeId: string;
  reviewerRole: string;
  verdict: "approve" | "reject";
  issuedAt: string;
  expiresAt: string;
  receivedAt: string;
  consumedAt?: string;
  signatureJson: string;
  payloadJson: string;
}

export interface TransitionRecord {
  idempotencyKey: string;
  runId: string;
  milestoneId: string;
  fromState: string;
  toState: string;
  appliedAt: string;
  data: Record<string, unknown>;
}

export interface EventRecord {
  seq: number;
  at: string;
  runId?: string;
  extensionId?: string;
  type: string;
  data: Record<string, unknown>;
}

export interface ExtensionRecord {
  id: string;
  version: string;
  manifestJson: string;
  grantsJson: string;
  state: ExtensionState;
  activatedAt?: string;
  lastError?: string;
}

export interface PeerRecord {
  peerId: string;
  spiffeId: string;
  fingerprint: string;
  roles: string[];
  trustDomain: string;
  endpoint?: string;
  pairedAt: string;
  revokedAt?: string;
}

interface SqliteRow {
  [key: string]: unknown;
}

function json<T>(value: unknown, fallback: T): T {
  if (typeof value !== "string" || value.length === 0) return fallback;
  return JSON.parse(value) as T;
}

function rowToRun(row: SqliteRow): RunRecord {
  return {
    runId: String(row.run_id),
    status: row.status as RunStatus,
    workerKernelId: String(row.worker_kernel_id),
    workerIdentity: String(row.worker_identity),
    workerRoles: json<string[]>(row.worker_roles, []),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    data: json<Record<string, unknown>>(row.data, {}),
  };
}

function rowToMilestone(row: SqliteRow): MilestoneRecord {
  return {
    runId: String(row.run_id),
    milestoneId: String(row.milestone_id),
    state: row.state as MilestoneState,
    snapshotDigest: row.snapshot_digest === null ? null : String(row.snapshot_digest),
    attempt: Number(row.attempt),
    updatedAt: String(row.updated_at),
  };
}

function rowToObligation(row: SqliteRow): ObligationRecord {
  return {
    id: String(row.id),
    runId: String(row.run_id),
    milestoneId: String(row.milestone_id),
    snapshotDigest: String(row.snapshot_digest),
    attempt: Number(row.attempt),
    policyId: String(row.policy_id),
    kind: String(row.kind),
    state: row.state as ObligationState,
    requiredCount: Number(row.required_count),
    excludeRoles: json<string[]>(row.exclude_roles, []),
    evidence: json<string[]>(row.evidence, []),
    peerTrustDomain:
      row.peer_trust_domain === null ? undefined : String(row.peer_trust_domain),
    idempotencyKey: String(row.idempotency_key),
    createdAt: String(row.created_at),
    deadlineAt: String(row.deadline_at),
    taskId: row.task_id === null ? undefined : String(row.task_id),
    reviewerKernelId:
      row.reviewer_kernel_id === null ? undefined : String(row.reviewer_kernel_id),
    lastError: row.last_error === null ? undefined : String(row.last_error),
  };
}

function rowToApproval(row: SqliteRow): ApprovalRecord {
  return {
    id: String(row.id),
    obligationId: String(row.obligation_id),
    reviewId: String(row.review_id),
    runId: String(row.run_id),
    milestoneId: String(row.milestone_id),
    snapshotDigest: String(row.snapshot_digest),
    attempt: Number(row.attempt),
    reviewerId: String(row.reviewer_id),
    reviewerSpiffeId: String(row.reviewer_spiffe_id),
    reviewerRole: String(row.reviewer_role),
    verdict: row.verdict as "approve" | "reject",
    issuedAt: String(row.issued_at),
    expiresAt: String(row.expires_at),
    receivedAt: String(row.received_at),
    consumedAt: row.consumed_at === null ? undefined : String(row.consumed_at),
    signatureJson: String(row.signature_json),
    payloadJson: String(row.payload_json),
  };
}

function rowToTransition(row: SqliteRow): TransitionRecord {
  return {
    idempotencyKey: String(row.idempotency_key),
    runId: String(row.run_id),
    milestoneId: String(row.milestone_id),
    fromState: String(row.from_state),
    toState: String(row.to_state),
    appliedAt: String(row.applied_at),
    data: json<Record<string, unknown>>(row.data, {}),
  };
}

function rowToEvent(row: SqliteRow): EventRecord {
  return {
    seq: Number(row.seq),
    at: String(row.at),
    runId: row.run_id === null ? undefined : String(row.run_id),
    extensionId:
      row.extension_id === null ? undefined : String(row.extension_id),
    type: String(row.type),
    data: json<Record<string, unknown>>(row.data, {}),
  };
}

function rowToPeer(row: SqliteRow): PeerRecord {
  return {
    peerId: String(row.peer_id),
    spiffeId: String(row.spiffe_id),
    fingerprint: String(row.fingerprint),
    roles: json<string[]>(row.roles, []),
    trustDomain: String(row.trust_domain),
    endpoint: row.endpoint === null ? undefined : String(row.endpoint),
    pairedAt: String(row.paired_at),
    revokedAt: row.revoked_at === null ? undefined : String(row.revoked_at),
  };
}

function rowToExtension(row: SqliteRow): ExtensionRecord {
  return {
    id: String(row.id),
    version: String(row.version),
    manifestJson: String(row.manifest_json),
    grantsJson: String(row.grants_json),
    state: row.state as ExtensionState,
    activatedAt:
      row.activated_at === null ? undefined : String(row.activated_at),
    lastError: row.last_error === null ? undefined : String(row.last_error),
  };
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  worker_kernel_id TEXT NOT NULL,
  worker_identity TEXT NOT NULL,
  worker_roles TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS milestones (
  run_id TEXT NOT NULL,
  milestone_id TEXT NOT NULL,
  state TEXT NOT NULL,
  snapshot_digest TEXT,
  attempt INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (run_id, milestone_id)
);

CREATE TABLE IF NOT EXISTS snapshots (
  digest TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  milestone_id TEXT NOT NULL,
  ref_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- A content digest can be reused by a new run. Authority is not deduplicated:
-- each logical run/milestone binding must be recorded separately.
CREATE TABLE IF NOT EXISTS snapshot_bindings (
  run_id TEXT NOT NULL,
  milestone_id TEXT NOT NULL,
  digest TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (run_id, milestone_id, digest)
);

CREATE TABLE IF NOT EXISTS obligations (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  milestone_id TEXT NOT NULL,
  snapshot_digest TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  policy_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  state TEXT NOT NULL,
  required_count INTEGER NOT NULL,
  exclude_roles TEXT NOT NULL,
  evidence TEXT NOT NULL,
  peer_trust_domain TEXT,
  idempotency_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  deadline_at TEXT NOT NULL,
  task_id TEXT,
  reviewer_kernel_id TEXT,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS obligations_pending
  ON obligations (run_id, milestone_id, state);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  obligation_id TEXT NOT NULL,
  review_id TEXT NOT NULL UNIQUE,
  run_id TEXT NOT NULL,
  milestone_id TEXT NOT NULL,
  snapshot_digest TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  reviewer_id TEXT NOT NULL,
  reviewer_spiffe_id TEXT NOT NULL,
  reviewer_role TEXT NOT NULL,
  verdict TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  consumed_at TEXT,
  signature_json TEXT NOT NULL,
  payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_obligation
  ON approvals (obligation_id, verdict);

CREATE TABLE IF NOT EXISTS transitions (
  idempotency_key TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  milestone_id TEXT NOT NULL,
  from_state TEXT NOT NULL,
  to_state TEXT NOT NULL,
  applied_at TEXT NOT NULL,
  data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  run_id TEXT,
  extension_id TEXT,
  type TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_run ON events (run_id, seq);

CREATE TABLE IF NOT EXISTS extensions (
  id TEXT PRIMARY KEY,
  version TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  grants_json TEXT NOT NULL,
  state TEXT NOT NULL,
  activated_at TEXT,
  last_error TEXT
);

CREATE TABLE IF NOT EXISTS peers (
  peer_id TEXT PRIMARY KEY,
  spiffe_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  roles TEXT NOT NULL,
  trust_domain TEXT NOT NULL,
  endpoint TEXT,
  paired_at TEXT NOT NULL,
  revoked_at TEXT
);

-- Revoked certificate fingerprints are tombstones, not merely a mutable field on
-- the latest peer row. They survive a later certificate rotation and prevent an
-- old signing identity from becoming authoritative again after re-pairing.
CREATE TABLE IF NOT EXISTS peer_revocations (
  fingerprint TEXT PRIMARY KEY,
  peer_id TEXT NOT NULL,
  spiffe_id TEXT NOT NULL,
  revoked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS peer_revocations_peer ON peer_revocations (peer_id);

-- A pre-tombstone store may already have discarded earlier fingerprints by
-- rotating its single peers row. Retiring that identity is the only safe
-- migration: reusing the old SPIFFE peer ID could otherwise revive history that
-- this process cannot reconstruct.
CREATE TABLE IF NOT EXISTS retired_peer_identities (
  peer_id TEXT PRIMARY KEY,
  retired_at TEXT NOT NULL
);

-- Backfill stores created before fingerprint tombstones existed. This must run on
-- every open so an old peers.revoked_at row cannot become re-pairable after
-- upgrade.
INSERT OR IGNORE INTO peer_revocations (fingerprint, peer_id, spiffe_id, revoked_at)
SELECT fingerprint, peer_id, spiffe_id, revoked_at
FROM peers
WHERE revoked_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`;

export class Store {
  readonly db: DatabaseSync;
  private statements = new Map<string, StatementSync>();

  private constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = FULL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    const tableExists = (name: string) => this.db.prepare(
      "SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = ?",
    ).get(name) !== undefined;
    const migrateLegacyPeerRows = tableExists("peers") && !tableExists("retired_peer_identities");
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      this.db.exec(SCHEMA);
      if (migrateLegacyPeerRows) {
        this.db.prepare(
          `INSERT OR IGNORE INTO retired_peer_identities (peer_id, retired_at)
           SELECT peer_id, COALESCE(revoked_at, ?) FROM peers`,
        ).run(new Date().toISOString());
      }
      this.db.exec("COMMIT;");
    } catch (error) {
      this.db.exec("ROLLBACK;");
      throw error;
    }
  }

  static open(path: string): Store {
    return new Store(path);
  }

  close(): void {
    this.statements.clear();
    this.db.close();
  }

  private stmt(sql: string): StatementSync {
    const cached = this.statements.get(sql);
    if (cached) return cached;
    const statement = this.db.prepare(sql);
    this.statements.set(sql, statement);
    return statement;
  }

  /** Run `fn` atomically. Nested transactions are not supported. */
  transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      this.db.exec("COMMIT;");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK;");
      throw error;
    }
  }

  // ---- runs ----

  createRun(run: RunRecord): void {
    this.stmt(
      `INSERT INTO runs (run_id, status, worker_kernel_id, worker_identity, worker_roles, created_at, updated_at, data)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      run.runId,
      run.status,
      run.workerKernelId,
      run.workerIdentity,
      JSON.stringify(run.workerRoles),
      run.createdAt,
      run.updatedAt,
      JSON.stringify(run.data),
    );
  }

  getRun(runId: string): RunRecord | undefined {
    const row = this.stmt("SELECT * FROM runs WHERE run_id = ?").get(runId) as
      | SqliteRow
      | undefined;
    return row ? rowToRun(row) : undefined;
  }

  setRunStatus(runId: string, status: RunStatus, at: string): void {
    this.stmt("UPDATE runs SET status = ?, updated_at = ? WHERE run_id = ?").run(
      status,
      at,
      runId,
    );
  }

  // ---- milestones ----

  getMilestone(runId: string, milestoneId: string): MilestoneRecord | undefined {
    const row = this.stmt(
      "SELECT * FROM milestones WHERE run_id = ? AND milestone_id = ?",
    ).get(runId, milestoneId) as SqliteRow | undefined;
    return row ? rowToMilestone(row) : undefined;
  }

  upsertMilestone(record: MilestoneRecord): void {
    this.stmt(
      `INSERT INTO milestones (run_id, milestone_id, state, snapshot_digest, attempt, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (run_id, milestone_id) DO UPDATE SET
         state = excluded.state,
         snapshot_digest = excluded.snapshot_digest,
         attempt = excluded.attempt,
         updated_at = excluded.updated_at`,
    ).run(
      record.runId,
      record.milestoneId,
      record.state,
      record.snapshotDigest,
      record.attempt,
      record.updatedAt,
    );
  }

  // ---- snapshots ----

  putSnapshot(ref: SnapshotRef): void {
    this.stmt(
      `INSERT INTO snapshots (digest, run_id, milestone_id, ref_json, created_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (digest) DO NOTHING`,
    ).run(ref.digest, ref.runId, ref.milestoneId, JSON.stringify(ref), ref.createdAt);
    this.stmt(
      `INSERT INTO snapshot_bindings (run_id, milestone_id, digest, created_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (run_id, milestone_id, digest) DO NOTHING`,
    ).run(ref.runId, ref.milestoneId, ref.digest, ref.createdAt);
  }

  snapshotBelongsToRun(digest: string, runId: string): boolean {
    const row = this.stmt(
      "SELECT 1 AS present FROM snapshot_bindings WHERE digest = ? AND run_id = ? LIMIT 1",
    ).get(digest, runId) as SqliteRow | undefined;
    return !!row;
  }

  getSnapshot(digest: string): SnapshotRef | undefined {
    const row = this.stmt("SELECT ref_json FROM snapshots WHERE digest = ?").get(
      digest,
    ) as SqliteRow | undefined;
    return row ? json<SnapshotRef | undefined>(row.ref_json, undefined) : undefined;
  }

  // ---- obligations ----

  createObligation(record: ObligationRecord): { record: ObligationRecord; created: boolean } {
    const existing = this.getObligationByIdempotencyKey(record.idempotencyKey);
    if (existing) return { record: existing, created: false };
    this.stmt(
      `INSERT INTO obligations
        (id, run_id, milestone_id, snapshot_digest, attempt, policy_id, kind, state,
         required_count, exclude_roles, evidence, peer_trust_domain,
         idempotency_key, created_at, deadline_at, task_id, reviewer_kernel_id, last_error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      record.id,
      record.runId,
      record.milestoneId,
      record.snapshotDigest,
      record.attempt,
      record.policyId,
      record.kind,
      record.state,
      record.requiredCount,
      JSON.stringify(record.excludeRoles),
      JSON.stringify(record.evidence),
      record.peerTrustDomain ?? null,
      record.idempotencyKey,
      record.createdAt,
      record.deadlineAt,
      record.taskId ?? null,
      record.reviewerKernelId ?? null,
      record.lastError ?? null,
    );
    return { record, created: true };
  }

  getObligation(id: string): ObligationRecord | undefined {
    const row = this.stmt("SELECT * FROM obligations WHERE id = ?").get(id) as
      | SqliteRow
      | undefined;
    return row ? rowToObligation(row) : undefined;
  }

  getObligationByIdempotencyKey(key: string): ObligationRecord | undefined {
    const row = this.stmt(
      "SELECT * FROM obligations WHERE idempotency_key = ?",
    ).get(key) as SqliteRow | undefined;
    return row ? rowToObligation(row) : undefined;
  }

  getObligationByTaskId(taskId: string): ObligationRecord | undefined {
    const row = this.stmt("SELECT * FROM obligations WHERE task_id = ?").get(taskId) as
      | SqliteRow
      | undefined;
    return row ? rowToObligation(row) : undefined;
  }

  listObligations(filter: {
    runId?: string;
    milestoneId?: string;
    states?: ObligationState[];
  } = {}): ObligationRecord[] {
    const clauses: string[] = [];
    const params: Array<string> = [];
    if (filter.runId) {
      clauses.push("run_id = ?");
      params.push(filter.runId);
    }
    if (filter.milestoneId) {
      clauses.push("milestone_id = ?");
      params.push(filter.milestoneId);
    }
    if (filter.states && filter.states.length > 0) {
      clauses.push(`state IN (${filter.states.map(() => "?").join(",")})`);
      params.push(...filter.states);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.stmt(
      `SELECT * FROM obligations ${where} ORDER BY created_at ASC`,
    ).all(...params) as SqliteRow[];
    return rows.map(rowToObligation);
  }

  /**
   * Applies a state/diagnostic patch. `lastError` is a failure diagnostic that
   * is preserved across unrelated transitions by default: omitting it keeps the
   * stored value, a string records a new failure, and an explicit `null` is the
   * only way to clear it (used when a later accepted dispatch supersedes an
   * earlier dispatch failure). This keeps `dispatch_failed` evidence visible on
   * later `expired`/`rejected` rows for operator diagnosis.
   */
  updateObligation(
    id: string,
    patch: Partial<
      Pick<ObligationRecord, "state" | "taskId" | "reviewerKernelId">
    > & { lastError?: string | null },
  ): void {
    const current = this.getObligation(id);
    if (!current) throw new Error(`unknown obligation ${id}`);
    const lastError =
      "lastError" in patch ? patch.lastError ?? null : current.lastError ?? null;
    this.stmt(
      `UPDATE obligations SET state = ?, task_id = ?, reviewer_kernel_id = ?, last_error = ?
       WHERE id = ?`,
    ).run(
      patch.state ?? current.state,
      patch.taskId ?? current.taskId ?? null,
      patch.reviewerKernelId ?? current.reviewerKernelId ?? null,
      lastError,
      id,
    );
  }

  // ---- approvals ----

  insertApproval(record: ApprovalRecord): { inserted: boolean; existing?: ApprovalRecord } {
    const existing = this.getApprovalByReviewId(record.reviewId);
    if (existing) return { inserted: false, existing };
    this.stmt(
      `INSERT INTO approvals
        (id, obligation_id, review_id, run_id, milestone_id, snapshot_digest, attempt,
         reviewer_id, reviewer_spiffe_id, reviewer_role, verdict, issued_at, expires_at,
         received_at, consumed_at, signature_json, payload_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      record.id,
      record.obligationId,
      record.reviewId,
      record.runId,
      record.milestoneId,
      record.snapshotDigest,
      record.attempt,
      record.reviewerId,
      record.reviewerSpiffeId,
      record.reviewerRole,
      record.verdict,
      record.issuedAt,
      record.expiresAt,
      record.receivedAt,
      record.consumedAt ?? null,
      record.signatureJson,
      record.payloadJson,
    );
    return { inserted: true };
  }

  getApprovalByReviewId(reviewId: string): ApprovalRecord | undefined {
    const row = this.stmt("SELECT * FROM approvals WHERE review_id = ?").get(
      reviewId,
    ) as SqliteRow | undefined;
    return row ? rowToApproval(row) : undefined;
  }

  listApprovals(obligationId: string): ApprovalRecord[] {
    const rows = this.stmt(
      "SELECT * FROM approvals WHERE obligation_id = ? ORDER BY received_at ASC",
    ).all(obligationId) as SqliteRow[];
    return rows.map(rowToApproval);
  }

  consumeApprovals(obligationId: string, at: string): void {
    this.stmt(
      "UPDATE approvals SET consumed_at = ? WHERE obligation_id = ? AND consumed_at IS NULL",
    ).run(at, obligationId);
  }

  // ---- transitions ----

  getTransition(idempotencyKey: string): TransitionRecord | undefined {
    const row = this.stmt(
      "SELECT * FROM transitions WHERE idempotency_key = ?",
    ).get(idempotencyKey) as SqliteRow | undefined;
    return row ? rowToTransition(row) : undefined;
  }

  insertTransition(record: TransitionRecord): { inserted: boolean; existing?: TransitionRecord } {
    const existing = this.getTransition(record.idempotencyKey);
    if (existing) return { inserted: false, existing };
    this.stmt(
      `INSERT INTO transitions
        (idempotency_key, run_id, milestone_id, from_state, to_state, applied_at, data)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      record.idempotencyKey,
      record.runId,
      record.milestoneId,
      record.fromState,
      record.toState,
      record.appliedAt,
      JSON.stringify(record.data),
    );
    return { inserted: true };
  }

  // ---- events ----

  appendEvent(event: Omit<EventRecord, "seq">): number {
    const result = this.stmt(
      `INSERT INTO events (at, run_id, extension_id, type, data)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(
      event.at,
      event.runId ?? null,
      event.extensionId ?? null,
      event.type,
      JSON.stringify(event.data),
    );
    return Number(result.lastInsertRowid);
  }

  listEvents(filter: { runId?: string; afterSeq?: number; limit?: number } = {}): EventRecord[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];
    if (filter.runId) {
      clauses.push("run_id = ?");
      params.push(filter.runId);
    }
    if (filter.afterSeq !== undefined) {
      clauses.push("seq > ?");
      params.push(filter.afterSeq);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    params.push(filter.limit ?? 1000);
    const rows = this.stmt(
      `SELECT * FROM events ${where} ORDER BY seq ASC LIMIT ?`,
    ).all(...params) as SqliteRow[];
    return rows.map(rowToEvent);
  }

  // ---- extensions ----

  upsertExtension(record: ExtensionRecord): void {
    this.stmt(
      `INSERT INTO extensions (id, version, manifest_json, grants_json, state, activated_at, last_error)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET
         version = excluded.version,
         manifest_json = excluded.manifest_json,
         grants_json = excluded.grants_json,
         state = excluded.state,
         activated_at = excluded.activated_at,
         last_error = excluded.last_error`,
    ).run(
      record.id,
      record.version,
      record.manifestJson,
      record.grantsJson,
      record.state,
      record.activatedAt ?? null,
      record.lastError ?? null,
    );
  }

  getExtension(id: string): ExtensionRecord | undefined {
    const row = this.stmt("SELECT * FROM extensions WHERE id = ?").get(id) as
      | SqliteRow
      | undefined;
    return row ? rowToExtension(row) : undefined;
  }

  listExtensions(): ExtensionRecord[] {
    const rows = this.stmt(
      "SELECT * FROM extensions ORDER BY id ASC",
    ).all() as SqliteRow[];
    return rows.map(rowToExtension);
  }

  // ---- peers ----

  upsertPeer(record: PeerRecord): void {
    this.stmt(
      `INSERT INTO peers (peer_id, spiffe_id, fingerprint, roles, trust_domain, endpoint, paired_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (peer_id) DO UPDATE SET
         spiffe_id = excluded.spiffe_id,
         fingerprint = excluded.fingerprint,
         roles = excluded.roles,
         trust_domain = excluded.trust_domain,
         endpoint = excluded.endpoint,
         paired_at = excluded.paired_at,
         revoked_at = excluded.revoked_at`,
    ).run(
      record.peerId,
      record.spiffeId,
      record.fingerprint,
      JSON.stringify(record.roles),
      record.trustDomain,
      record.endpoint ?? null,
      record.pairedAt,
      record.revokedAt ?? null,
    );
  }

  private hydratePeer(row: SqliteRow | undefined): PeerRecord | undefined {
    if (!row) return undefined;
    const fingerprintRevocation = this.stmt(
      "SELECT revoked_at FROM peer_revocations WHERE fingerprint = ?",
    ).get(String(row.fingerprint)) as { revoked_at?: unknown } | undefined;
    const identityRetirement = this.stmt(
      "SELECT retired_at FROM retired_peer_identities WHERE peer_id = ?",
    ).get(String(row.peer_id)) as { retired_at?: unknown } | undefined;
    return rowToPeer({
      ...row,
      revoked_at: row.revoked_at ?? fingerprintRevocation?.revoked_at ?? identityRetirement?.retired_at ?? null,
    });
  }

  getPeer(peerId: string): PeerRecord | undefined {
    const row = this.stmt("SELECT * FROM peers WHERE peer_id = ?").get(peerId) as
      | SqliteRow
      | undefined;
    return this.hydratePeer(row);
  }

  listPeers(): PeerRecord[] {
    const rows = this.stmt("SELECT * FROM peers ORDER BY peer_id ASC").all() as SqliteRow[];
    return rows.map((row) => this.hydratePeer(row)!).filter(Boolean);
  }

  isPeerFingerprintRevoked(fingerprint: string): boolean {
    const row = this.stmt(
      "SELECT 1 AS present FROM peer_revocations WHERE fingerprint = ?",
    ).get(fingerprint) as { present?: unknown } | undefined;
    return row !== undefined;
  }

  isPeerIdentityRetired(peerId: string): boolean {
    const row = this.stmt(
      "SELECT 1 AS present FROM retired_peer_identities WHERE peer_id = ?",
    ).get(peerId) as { present?: unknown } | undefined;
    return row !== undefined;
  }

  /** Tombstone first so a crash can never make a revocation reversible. */
  revokePeer(peerId: string, at: string): void {
    const peer = this.getPeer(peerId);
    if (!peer) return;
    this.stmt(
      `INSERT OR IGNORE INTO peer_revocations (fingerprint, peer_id, spiffe_id, revoked_at)
       VALUES (?, ?, ?, ?)`,
    ).run(peer.fingerprint, peer.peerId, peer.spiffeId, at);
    this.stmt("UPDATE peers SET revoked_at = ? WHERE peer_id = ?").run(at, peerId);
  }

  // ---- kv ----

  getKv(key: string): string | undefined {
    const row = this.stmt("SELECT value FROM kv WHERE key = ?").get(key) as
      | SqliteRow
      | undefined;
    return row ? String(row.value) : undefined;
  }

  setKv(key: string, value: string): void {
    this.stmt(
      `INSERT INTO kv (key, value) VALUES (?, ?)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
    ).run(key, value);
  }
}
