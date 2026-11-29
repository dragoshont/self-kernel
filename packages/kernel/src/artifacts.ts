import { createHash, randomUUID } from "node:crypto";
import {
  access,
  chmod,
  lstat,
  mkdir,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { digestOf, type ArtifactFileRef, type SnapshotRef } from "@self/contracts";
import type { CreateSnapshotInput } from "./types.js";
export type { CreateSnapshotInput };

export interface ArtifactStoreOptions {
  root: string;
  maxFiles?: number;
  maxFileBytes?: number;
  maxTotalBytes?: number;
}

interface FileEntry {
  relativePath: string;
  sha256: string;
  size: number;
  bytes: Uint8Array;
}

export class ArtifactStore {
  private readonly root: string;
  private readonly maxFiles: number;
  private readonly maxFileBytes: number;
  private readonly maxTotalBytes: number;

  constructor(options: ArtifactStoreOptions) {
    this.root = options.root;
    this.maxFiles = options.maxFiles ?? 1000;
    this.maxFileBytes = options.maxFileBytes ?? 8 * 1024 * 1024;
    this.maxTotalBytes = options.maxTotalBytes ?? 64 * 1024 * 1024;
  }

  async createSnapshot(input: CreateSnapshotInput): Promise<SnapshotRef> {
    const exclude = input.exclude ?? [];
    const entries = await this.collectFiles(input.sourceDir, exclude);
    entries.sort((a, b) => a.relativePath.localeCompare(b.relativePath));

    if (entries.length > this.maxFiles) {
      throw new Error("limit: too many files");
    }
    let total = 0;
    for (const entry of entries) {
      if (entry.size > this.maxFileBytes) {
        throw new Error("limit: file exceeds maxFileBytes");
      }
      total += entry.size;
      if (total > this.maxTotalBytes) {
        throw new Error("limit: total bytes exceed maxTotalBytes");
      }
    }

    const digestInput = {
      files: entries.map((entry) => ({
        path: entry.relativePath,
        sha256: entry.sha256,
        size: entry.size,
      })),
    };
    const digest = digestOf(digestInput);

    const now = input.now ?? new Date();
    if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
      throw new Error("invalid input: now must be a Date");
    }
    const snapshot: SnapshotRef = {
      digest,
      runId: input.runId,
      milestoneId: input.milestoneId,
      files: entries.map((entry) => ({
        path: entry.relativePath,
        sha256: entry.sha256,
        size: entry.size,
      })),
      createdAt: now.toISOString(),
    };

    const snapshotsDir = path.join(this.root, "snapshots");
    await mkdir(snapshotsDir, { recursive: true });
    const targetDir = path.join(snapshotsDir, digest);

    if (await pathExists(targetDir)) {
      const existing = this.getSnapshot(digest);
      // The digest identifies immutable files. Return the caller's run/milestone
      // binding without rewriting the already-stored manifest.
      if (existing) return { ...snapshot };
    }

    const tempDir = path.join(snapshotsDir, `.tmp-${digest}-${randomUUID()}`);
    await mkdir(tempDir, { recursive: true });
    try {
      const filesDir = path.join(tempDir, "files");
      await mkdir(filesDir, { recursive: true });
      for (const entry of entries) {
        const segments = entry.relativePath.split("/");
        const dest = path.join(filesDir, ...segments);
        await mkdir(path.dirname(dest), { recursive: true });
        await writeFile(dest, entry.bytes);
      }
      await writeFile(
        path.join(tempDir, "manifest.json"),
        JSON.stringify(snapshot, null, 2),
      );
      await chmodTree(tempDir);
      try {
        await rename(tempDir, targetDir);
      } catch (err) {
        if (isExistsError(err)) {
          await rm(tempDir, { recursive: true, force: true }).catch(() => {});
          const existing = this.getSnapshot(digest);
          if (existing) return { ...snapshot };
        }
        throw err;
      }
    } catch (err) {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {});
      throw err;
    }

    return snapshot;
  }

  getSnapshot(digest: string): SnapshotRef | undefined {
    if (!/^[0-9a-f]{64}$/.test(digest)) return undefined;
    const manifestPath = path.join(this.root, "snapshots", digest, "manifest.json");
    let raw: string;
    try {
      raw = readFileSync(manifestPath, "utf8");
    } catch (err) {
      if (isNoent(err)) return undefined;
      throw err;
    }
    let snapshot: SnapshotRef;
    try {
      snapshot = JSON.parse(raw) as SnapshotRef;
      if (!isValidSnapshot(snapshot, digest)) return undefined;
    } catch {
      return undefined;
    }
    return snapshot;
  }

  async readFile(digest: string, filePath: string): Promise<Uint8Array> {
    if (path.isAbsolute(filePath)) {
      throw new Error("invalid path: absolute path not allowed");
    }
    if (filePath.includes("\\")) {
      throw new Error("invalid path: backslash not allowed");
    }
    const segments = filePath.split("/");
    if (segments.some((segment) => segment === "..")) {
      throw new Error("invalid path: traversal not allowed");
    }
    const normalized = segments.filter((s) => s !== "").join("/");
    if (normalized === "") {
      throw new Error("invalid path: empty path");
    }
    const base = path.join(this.root, "snapshots", digest, "files");
    const resolved = path.resolve(base, ...normalized.split("/"));
    if (resolved !== base && !resolved.startsWith(base + path.sep)) {
      throw new Error("invalid path: resolves outside snapshot");
    }

    const snapshot = this.getSnapshot(digest);
    if (!snapshot) {
      throw new Error("snapshot not found");
    }
    const entry = snapshot.files.find((f) => f.path === normalized);
    if (!entry) {
      throw new Error("file not in manifest");
    }

    const bytes = await readFile(resolved);
    const buf = Buffer.from(bytes);
    const hash = createHash("sha256").update(buf).digest("hex");
    if (hash !== entry.sha256) {
      throw new Error("sha256 mismatch");
    }
    if (buf.byteLength !== entry.size) {
      throw new Error("size mismatch");
    }
    return new Uint8Array(buf);
  }

  async verify(digest: string): Promise<boolean> {
    const snapshot = this.getSnapshot(digest);
    if (!snapshot) return false;
    const base = path.join(this.root, "snapshots", digest, "files");
    for (const entry of snapshot.files) {
      const segments = entry.path.split("/");
      if (segments.some((s) => s === "..")) return false;
      const filePath = path.join(base, ...segments);
      if (filePath !== base && !filePath.startsWith(base + path.sep)) return false;
      try {
        const bytes = await readFile(filePath);
        const buf = Buffer.from(bytes);
        const hash = createHash("sha256").update(buf).digest("hex");
        if (hash !== entry.sha256) return false;
        if (buf.byteLength !== entry.size) return false;
      } catch {
        return false;
      }
    }
    return true;
  }

  private async collectFiles(sourceDir: string, exclude: string[]): Promise<FileEntry[]> {
    const normalizedExcludes = exclude.map((e) =>
      e.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, ""),
    );
    const entries: FileEntry[] = [];
    let totalBytes = 0;

    const walk = async (dir: string, rel: string): Promise<void> => {
      const items = await readdir(dir, { withFileTypes: true });
      for (const item of items) {
        const posixRel = rel === "" ? item.name : `${rel}/${item.name}`;
        if (isExcluded(posixRel, normalizedExcludes)) continue;
        const abs = path.join(dir, item.name);
        const st = await lstat(abs);
        if (st.isSymbolicLink()) {
          throw new Error("unsupported file type");
        }
        if (st.isDirectory()) {
          await walk(abs, posixRel);
        } else if (st.isFile()) {
          if (entries.length >= this.maxFiles) {
            throw new Error("limit: too many files");
          }
          if (st.size > this.maxFileBytes) {
            throw new Error("limit: file exceeds maxFileBytes");
          }
          totalBytes += st.size;
          if (totalBytes > this.maxTotalBytes) {
            throw new Error("limit: total bytes exceed maxTotalBytes");
          }
          const buf = await readFile(abs);
          const bytes = new Uint8Array(buf);
          const hash = createHash("sha256").update(bytes).digest("hex");
          entries.push({
            relativePath: posixRel,
            sha256: hash,
            size: bytes.byteLength,
            bytes,
          });
        } else {
          throw new Error("unsupported file type");
        }
      }
    };

    await walk(sourceDir, "");
    entries.sort((a, b) =>
      a.relativePath < b.relativePath
        ? -1
        : a.relativePath > b.relativePath
          ? 1
          : 0,
    );
    return entries;
  }
}

function isValidSnapshot(snapshot: SnapshotRef, digest: string): boolean {
  if (
    !snapshot ||
    snapshot.digest !== digest ||
    typeof snapshot.runId !== "string" ||
    typeof snapshot.milestoneId !== "string" ||
    !Array.isArray(snapshot.files)
  ) {
    return false;
  }
  const paths = new Set<string>();
  const files: ArtifactFileRef[] = [];
  for (const entry of snapshot.files) {
    if (
      !entry ||
      typeof entry.path !== "string" ||
      entry.path.length === 0 ||
      path.isAbsolute(entry.path) ||
      entry.path.includes("\\") ||
      entry.path.split("/").some((part) => part === "..") ||
      paths.has(entry.path) ||
      !/^[0-9a-f]{64}$/.test(entry.sha256) ||
      !Number.isInteger(entry.size) ||
      entry.size < 0
    ) {
      return false;
    }
    paths.add(entry.path);
    files.push({ path: entry.path, sha256: entry.sha256, size: entry.size });
  }
  return digestOf({ files }) === digest;
}

function isExcluded(rel: string, excludes: string[]): boolean {
  for (const ex of excludes) {
    if (ex === "") continue;
    if (rel === ex) return true;
    if (rel.startsWith(ex + "/")) return true;
  }
  return false;
}

async function pathExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

function isNoent(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ENOENT"
  );
}

function isExistsError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "EEXIST"
  );
}

async function chmodTree(dir: string): Promise<void> {
  const walk = async (d: string): Promise<void> => {
    const items = await readdir(d, { withFileTypes: true });
    for (const item of items) {
      const p = path.join(d, item.name);
      if (item.isDirectory()) {
        await walk(p);
        await chmod(p, 0o555).catch(() => {});
      } else {
        await chmod(p, 0o444).catch(() => {});
      }
    }
    await chmod(d, 0o555).catch(() => {});
  };
  await walk(dir);
}
