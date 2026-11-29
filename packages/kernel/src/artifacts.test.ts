import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  mkdtemp,
  rm,
  mkdir,
  writeFile,
  symlink,
  utimes,
  chmod,
  readdir,
  readFile as readFileFs,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { symlinkSync, unlinkSync } from "node:fs";
import { ArtifactStore } from "./artifacts.js";

let root: string;
let source: string;

async function makeWritable(dir: string): Promise<void> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) await makeWritable(p);
      await chmod(p, 0o755).catch(() => {});
    }
    await chmod(dir, 0o755).catch(() => {});
  } catch {
    // ignore
  }
}

async function cleanup(dir: string): Promise<void> {
  await makeWritable(dir);
  await rm(dir, { recursive: true, force: true }).catch(() => {});
}

beforeEach(async () => {
  root = await mkdtemp(path.join(tmpdir(), "artroot-"));
  source = await mkdtemp(path.join(tmpdir(), "artsrc-"));
});

afterEach(async () => {
  await cleanup(root);
  await cleanup(source);
});

async function writeTree(base: string, files: Record<string, string>): Promise<void> {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(base, ...rel.split("/"));
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content);
  }
}

describe("ArtifactStore", () => {
  it("deterministic digest for identical trees with different mtimes", async () => {
    await writeTree(source, { "a.txt": "hello", "sub/b.txt": "world" });
    const source2 = await mkdtemp(path.join(tmpdir(), "artsrc2-"));
    await writeTree(source2, { "a.txt": "hello", "sub/b.txt": "world" });
    // change mtimes
    const now = new Date();
    await utimes(path.join(source, "a.txt"), now, new Date(now.getTime() + 1000));
    await utimes(path.join(source2, "a.txt"), new Date(0), new Date(0));

    const store = new ArtifactStore({ root });
    const s1 = await store.createSnapshot({ runId: "r1", milestoneId: "m1", sourceDir: source });
    const s2 = await store.createSnapshot({ runId: "r2", milestoneId: "m2", sourceDir: source2 });
    expect(s1.digest).toBe(s2.digest);

    await cleanup(source2);
  });

  it("different content yields different digest", async () => {
    await writeTree(source, { "a.txt": "hello" });
    const store = new ArtifactStore({ root });
    const s1 = await store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source });

    const source2 = await mkdtemp(path.join(tmpdir(), "artsrc2-"));
    await writeTree(source2, { "a.txt": "goodbye" });
    const s2 = await store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source2 });
    expect(s1.digest).not.toBe(s2.digest);
    await cleanup(source2);
  });

  it("exclusion works", async () => {
    await writeTree(source, { "a.txt": "hello", "excluded/b.txt": "secret" });
    const store = new ArtifactStore({ root });
    const snap = await store.createSnapshot({
      runId: "r",
      milestoneId: "m",
      sourceDir: source,
      exclude: ["excluded"],
    });
    expect(snap.files.map((f) => f.path)).toEqual(["a.txt"]);
  });

  const canSymlink = (() => {
    const p = path.join(tmpdir(), `symtest-${Date.now()}`);
    try {
      symlinkSync(tmpdir(), p);
      unlinkSync(p);
      return true;
    } catch {
      return false;
    }
  })();

  it.skipIf(!canSymlink)("symlink rejection", async () => {
    await writeTree(source, { "a.txt": "hello" });
    // create symlink inside source
    await symlink(path.join(source, "a.txt"), path.join(source, "link.txt"));
    const store = new ArtifactStore({ root });
    await expect(
      store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source }),
    ).rejects.toThrow(/unsupported file type/);
  });

  it("maxFiles limit", async () => {
    await writeTree(source, { "a.txt": "1", "b.txt": "2" });
    const store = new ArtifactStore({ root, maxFiles: 1 });
    await expect(
      store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source }),
    ).rejects.toThrow(/limit/);
  });

  it("maxFileBytes limit", async () => {
    await writeTree(source, { "a.txt": "hello world" });
    const store = new ArtifactStore({ root, maxFileBytes: 3 });
    await expect(
      store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source }),
    ).rejects.toThrow(/limit/);
  });

  it("maxTotalBytes limit", async () => {
    await writeTree(source, { "a.txt": "hello", "b.txt": "world" });
    const store = new ArtifactStore({ root, maxTotalBytes: 5 });
    await expect(
      store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source }),
    ).rejects.toThrow(/limit/);
  });

  it("path traversal rejection and content tamper detection", async () => {
    await writeTree(source, { "a.txt": "hello" });
    const store = new ArtifactStore({ root });
    const snap = await store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source });

    await expect(store.readFile(snap.digest, "/etc/passwd")).rejects.toThrow();
    await expect(store.readFile(snap.digest, "../x")).rejects.toThrow();
    await expect(store.readFile(snap.digest, "a\\b")).rejects.toThrow();
    await expect(store.readFile(snap.digest, "sub/../a.txt")).rejects.toThrow();

    // tamper
    const filePath = path.join(root, "snapshots", snap.digest, "files", "a.txt");
    await chmod(filePath, 0o644);
    await writeFile(filePath, "tampered");
    await expect(store.readFile(snap.digest, "a.txt")).rejects.toThrow();
    const ok = await store.verify(snap.digest);
    expect(ok).toBe(false);
  });

  it("C09-11 rejects a tampered snapshot manifest instead of trusting the digest field", async () => {
    await writeTree(source, { "a.txt": "hello" });
    const store = new ArtifactStore({ root });
    const snapshot = await store.createSnapshot({
      runId: "r",
      milestoneId: "m",
      sourceDir: source,
    });
    const manifestPath = path.join(root, "snapshots", snapshot.digest, "manifest.json");
    await chmod(manifestPath, 0o644);
    const tampered = JSON.parse(await readFileFs(manifestPath, "utf8")) as Record<string, unknown>;
    tampered.files = [{ path: "a.txt", sha256: "0".repeat(64), size: 5 }];
    await writeFile(manifestPath, JSON.stringify(tampered));
    expect(store.getSnapshot(snapshot.digest)).toBeUndefined();
    await expect(store.readFile(snapshot.digest, "a.txt")).rejects.toThrow(/snapshot not found/);
  });

  it("idempotent re-create of same digest keeps logical run/milestone binding", async () => {
    await writeTree(source, { "a.txt": "hello" });
    const store = new ArtifactStore({ root });
    const s1 = await store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source });
    const s2 = await store.createSnapshot({ runId: "r", milestoneId: "m", sourceDir: source });
    const s3 = await store.createSnapshot({ runId: "r2", milestoneId: "m2", sourceDir: source });
    expect(s2.digest).toBe(s1.digest);
    expect(s3.digest).toBe(s1.digest);
    expect(s2).toMatchObject({ runId: "r", milestoneId: "m" });
    expect(s3).toMatchObject({ runId: "r2", milestoneId: "m2" });
    const got = store.getSnapshot(s1.digest);
    expect(got).toBeDefined();
    expect(got!.digest).toBe(s1.digest);
  });
});
