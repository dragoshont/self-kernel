import { randomBytes } from "node:crypto";
import { chmod, mkdir, open, readFile, rename, readdir, realpath } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import type { B6Arm } from "./experiment-b6-protocol.js";
import { canonicalB6, digestB6 } from "./experiment-b6-protocol.js";
import type { B6CallObservation, B6PrivateCallArtifact } from "./experiment-b6-live.js";

export interface B6CallLedgerRecord {
  readonly schemaVersion: "self-kernel.experiment-b6.call/1";
  readonly sequence: number;
  readonly callId: string;
  readonly recordedAt: string;
  readonly arm: B6Arm;
  readonly milestoneId: string;
  readonly milestoneOrdinal: number;
  readonly observation: B6CallObservation;
}

export interface B6EvidenceManifest {
  readonly schemaVersion: "self-kernel.experiment-b6.private/1";
  readonly runId: string;
  readonly createdAt: string;
  readonly sourceDigest: string;
  readonly definitionDigest: string;
  readonly matchDigest: string;
  readonly outPathDigest: string;
  readonly capturesRawModelOutputs: true;
  readonly capturesPromptText: true;
  readonly capturesProviderCredentials: false;
  readonly copiesEntireAuthState: false;
  readonly boundary: readonly string[];
}

export interface B6EvidenceCheckpoint {
  readonly schemaVersion: "self-kernel.experiment-b6.checkpoint/1";
  readonly sequence: number;
  readonly recordedAt: string;
  readonly label: string;
  readonly callCount: number;
  readonly state: unknown;
}

export interface B6PrivateEvidenceSummary {
  readonly runId: string;
  readonly retained: boolean;
  readonly classification: "private-sensitive-model-artifacts";
  readonly location: "<operator-private-dir>";
  readonly manifestSha256: string | null;
  readonly callLedgerEntries: number;
  readonly checkpoints: number;
  readonly containsRawPrompts: true;
  readonly containsRawModelOutputs: true;
  readonly containsCredentialMaterial: false;
  readonly containsEntireAuthState: false;
}

/**
 * Bounded private evidence store. It is never copied into the public report.
 * The append-only call ledger is fsynced before a raw prompt/output artifact is
 * attempted, so a parser failure cannot erase the fact that a call occurred.
 */
export class B6PrivateEvidenceStore {
  readonly root: string;
  readonly runId: string;
  private readonly ledgerPath: string;
  private readonly eventsPath: string;
  private readonly latestPath: string;
  private readonly calls: B6CallLedgerRecord[] = [];
  private queue: Promise<void> = Promise.resolve();
  private callSequence = 0;
  private checkpointSequence = 0;
  private initialized = false;
  private manifest: B6EvidenceManifest | null = null;

  constructor(rootPath: string, runId = `b6-${randomBytes(12).toString("hex")}`) {
    this.root = resolve(rootPath);
    this.runId = runId;
    this.ledgerPath = join(this.root, "call-ledger.ndjson");
    this.eventsPath = join(this.root, "events.ndjson");
    this.latestPath = join(this.root, "latest-checkpoint.json");
  }

  async initialize(input: Omit<B6EvidenceManifest, "schemaVersion" | "runId" | "createdAt" | "capturesRawModelOutputs" |
    "capturesPromptText" | "capturesProviderCredentials" | "copiesEntireAuthState" | "boundary"> & {
      boundary?: readonly string[];
    }): Promise<B6EvidenceManifest> {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    await chmod(this.root, 0o700);
    if ((await readdir(this.root)).length > 0) {
      throw new Error("B6 private evidence directory must be empty; recover existing interrupted runs instead of reusing them");
    }
    await Promise.all([
      mkdir(join(this.root, "calls"), { mode: 0o700 }),
      mkdir(join(this.root, "checkpoints"), { mode: 0o700 }),
      mkdir(join(this.root, "controllers"), { mode: 0o700 }),
      mkdir(join(this.root, "events"), { mode: 0o700 }),
    ]);
    const manifest: B6EvidenceManifest = {
      schemaVersion: "self-kernel.experiment-b6.private/1",
      runId: this.runId,
      createdAt: new Date().toISOString(),
      ...input,
      capturesRawModelOutputs: true,
      capturesPromptText: true,
      capturesProviderCredentials: false,
      copiesEntireAuthState: false,
      boundary: input.boundary ?? [
        "Contains raw prompts and final hosted model text for internal research only.",
        "Does not read, copy, list or serialize provider credential material or the authenticated XDG root.",
        "Controller state and signing identity are generated experiment-local data, not provider credentials.",
        "The public B6 report receives only hashes, classifications, timing, checks and sanitized tool/transition records.",
      ],
    };
    await atomicWrite(join(this.root, "manifest.json"), manifest);
    await appendDurable(this.eventsPath, {
      type: "run.initialized",
      recordedAt: new Date().toISOString(),
      runId: this.runId,
    });
    this.manifest = manifest;
    this.initialized = true;
    return manifest;
  }

  async controllerRoot(arm: B6Arm): Promise<string> {
    // The host and Node's permission checks use canonical workspace paths.
    return join(await realpath(join(this.root, "controllers")), arm);
  }

  async recordCall(
    binding: { arm: B6Arm; milestoneId: string; milestoneOrdinal: number },
    observation: B6CallObservation,
    artifact: B6PrivateCallArtifact,
  ): Promise<B6CallLedgerRecord> {
    this.requireInitialized();
    const sequence = ++this.callSequence;
    const record: B6CallLedgerRecord = {
      schemaVersion: "self-kernel.experiment-b6.call/1",
      sequence,
      callId: observation.callId,
      recordedAt: new Date().toISOString(),
      arm: binding.arm,
      milestoneId: binding.milestoneId,
      milestoneOrdinal: binding.milestoneOrdinal,
      observation,
    };
    // The sanitized append-only ledger is committed before the private raw
    // artifact. If raw storage fails, the call still exists as an evidence row.
    await this.enqueue(async () => {
      await appendDurable(this.ledgerPath, record);
      this.calls.push(record);
      const credentialShapedContent = containsCredentialShapedValue(artifact);
      await atomicWrite(join(this.root, "calls", `${String(sequence).padStart(6, "0")}-${observation.role}.json`), {
        schemaVersion: "self-kernel.experiment-b6.private-call/1",
        sequence,
        runId: this.runId,
        arm: binding.arm,
        milestoneId: binding.milestoneId,
        milestoneOrdinal: binding.milestoneOrdinal,
        callId: observation.callId,
        recordedAt: record.recordedAt,
        prompt: credentialShapedContent ? null : artifact.prompt,
        finalAssistantText: credentialShapedContent ? null : artifact.finalAssistantText,
        rawContext: credentialShapedContent ? null : artifact.rawContext,
        credentialShapedContentRedacted: credentialShapedContent,
        observation,
      });
      await atomicWrite(this.latestPath, {
        schemaVersion: "self-kernel.experiment-b6.latest/1",
        recordedAt: record.recordedAt,
        event: "call",
        callCount: this.calls.length,
        lastCall: record,
      });
    });
    return record;
  }

  async recordEvent(type: string, data: unknown): Promise<void> {
    this.requireInitialized();
    await this.enqueue(async () => {
      await appendDurable(this.eventsPath, {
        type,
        recordedAt: new Date().toISOString(),
        runId: this.runId,
        data,
      });
      await atomicWrite(this.latestPath, {
        schemaVersion: "self-kernel.experiment-b6.latest/1",
        recordedAt: new Date().toISOString(),
        event: type,
        callCount: this.calls.length,
        lastEvent: data,
      });
    });
  }

  async checkpoint(label: string, state: unknown): Promise<B6EvidenceCheckpoint> {
    this.requireInitialized();
    const checkpoint: B6EvidenceCheckpoint = {
      schemaVersion: "self-kernel.experiment-b6.checkpoint/1",
      sequence: ++this.checkpointSequence,
      recordedAt: new Date().toISOString(),
      label,
      callCount: this.calls.length,
      state,
    };
    await this.enqueue(async () => {
      const name = `${String(checkpoint.sequence).padStart(6, "0")}-${safeLabel(label)}.json`;
      await atomicWrite(join(this.root, "checkpoints", name), checkpoint);
      await atomicWrite(this.latestPath, checkpoint);
    });
    return checkpoint;
  }

  entries(): readonly B6CallLedgerRecord[] {
    return this.calls.map((entry) => ({ ...entry, observation: { ...entry.observation } }));
  }

  callsFor(arm: B6Arm): readonly B6CallLedgerRecord[] {
    return this.entries().filter((entry) => entry.arm === arm);
  }

  async summary(): Promise<B6PrivateEvidenceSummary> {
    this.requireInitialized();
    await this.queue;
    let manifestSha256: string | null = null;
    try {
      manifestSha256 = digestB6(await readFile(join(this.root, "manifest.json")));
    } catch {
      manifestSha256 = null;
    }
    return {
      runId: this.runId,
      retained: true,
      classification: "private-sensitive-model-artifacts",
      location: "<operator-private-dir>",
      manifestSha256,
      callLedgerEntries: this.calls.length,
      checkpoints: this.checkpointSequence,
      containsRawPrompts: true,
      containsRawModelOutputs: true,
      containsCredentialMaterial: false,
      containsEntireAuthState: false,
    };
  }

  async assertNoCredentialArtifacts(): Promise<void> {
    const names = await collectFileNames(this.root);
    const prohibited = names.filter((name) => /(?:credential|integration-auth|auth\.json|oauth|token)/iu.test(name));
    if (prohibited.length > 0) {
      throw new Error(`B6 private evidence tree contains a forbidden auth-shaped file name: ${prohibited[0]}`);
    }
  }

  private requireInitialized(): void {
    if (!this.initialized || !this.manifest) throw new Error("B6 private evidence store is not initialized");
  }

  private async enqueue(operation: () => Promise<void>): Promise<void> {
    const next = this.queue.then(operation);
    this.queue = next.catch(() => undefined);
    await next;
  }
}

export async function readB6RecoveryState(privateRoot: string): Promise<{
  readonly manifest: B6EvidenceManifest | null;
  readonly latest: unknown;
  readonly callLedger: readonly B6CallLedgerRecord[];
  readonly events: readonly unknown[];
  readonly controllerRoots: readonly string[];
}> {
  const root = await realpath(resolve(privateRoot));
  const manifest = await readJsonOrNull<B6EvidenceManifest>(join(root, "manifest.json"));
  const latest = await readJsonOrNull<unknown>(join(root, "latest-checkpoint.json"));
  const callLedger = await readNdjson<B6CallLedgerRecord>(join(root, "call-ledger.ndjson"));
  const events = await readNdjson<unknown>(join(root, "events.ndjson"));
  const controllers: string[] = [];
  try {
    for (const entry of await readdir(join(root, "controllers"), { withFileTypes: true })) {
      if (entry.isDirectory()) controllers.push(join(root, "controllers", entry.name));
    }
  } catch {
    // Missing controller roots are part of a truthful recovery result.
  }
  return { manifest, latest, callLedger, events, controllerRoots: controllers };
}

async function atomicWrite(path: string, value: unknown): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.tmp-${randomBytes(6).toString("hex")}`;
  const text = `${canonicalB6(value)}\n`;
  const handle = await open(temporary, "wx", 0o600);
  try {
    await handle.writeFile(text, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
  await chmod(temporary, 0o600);
  await rename(temporary, path);
}

async function appendDurable(path: string, value: unknown): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const handle = await open(path, "a", 0o600);
  try {
    await handle.writeFile(`${canonicalB6(value)}\n`, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function readJsonOrNull<T>(path: string): Promise<T | null> {
  try {
    return JSON.parse(await readFile(path, "utf8")) as T;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

async function readNdjson<T>(path: string): Promise<T[]> {
  try {
    const text = await readFile(path, "utf8");
    return text.split("\n").filter((line) => line.trim()).map((line) => JSON.parse(line) as T);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
}

async function collectFileNames(root: string): Promise<string[]> {
  const output: string[] = [];
  async function visit(directory: string): Promise<void> {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const child = join(directory, entry.name);
      output.push(entry.name);
      if (entry.isDirectory()) await visit(child);
    }
  }
  await visit(root);
  return output;
}

function containsCredentialShapedValue(artifact: B6PrivateCallArtifact): boolean {
  const text = `${artifact.prompt}\n${artifact.finalAssistantText ?? ""}\n${JSON.stringify(artifact.rawContext) ?? ""}`;
  return /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|Bearer\s+[A-Za-z0-9._-]{20,})\b/u.test(text) ||
    /["']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|authorization)["']?\s*[:=]\s*["'][^"']{8,}["']/iu.test(text);
}

function safeLabel(label: string): string {
  return label.toLowerCase().replace(/[^a-z0-9._-]+/gu, "-").slice(0, 80) || "checkpoint";
}
