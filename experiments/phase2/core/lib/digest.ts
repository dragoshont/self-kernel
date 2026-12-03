/**
 * Canonical source digest for the Phase 2 core experiment tree.
 *
 * Mirrors the frozen method in `scripts/source-digest.ts` (an 8-byte big-endian
 * path-length prefix, the POSIX relative path, a NUL separator, then raw bytes;
 * entries sorted by ascending UTF-8 byte order of the relative path) so the
 * experimental additions get provenance that is comparable to the baseline digest
 * without importing or editing the baseline script. Node builtins only.
 */

import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
import { join, resolve } from "node:path";

const PATH_LENGTH_BYTES = 8;
const NUL = Buffer.from([0x00]);

const EXCLUDED_NAMES = new Set([
  ".git",
  "node_modules",
  "dist",
  "coverage",
  ".vitest",
  ".DS_Store",
]);
const EXCLUDED_SUFFIXES = [
  ".tsbuildinfo",
  ".snap",
  ".log",
  ".db",
  ".db-wal",
  ".db-shm",
  ".db-journal",
  ".sqlite",
  ".sqlite3",
];

interface SourceEntry {
  readonly relativePath: string;
  readonly bytes: Uint8Array;
}

function isExcluded(name: string): boolean {
  if (EXCLUDED_NAMES.has(name)) return true;
  for (const suffix of EXCLUDED_SUFFIXES) if (name.endsWith(suffix)) return true;
  return false;
}

async function readRegular(absolutePath: string): Promise<Uint8Array> {
  const noFollow =
    typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0;
  const handle = await open(absolutePath, constants.O_RDONLY | noFollow);
  try {
    const st = await handle.stat();
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new Error(`sourceDigest: non-regular file or symlink: ${absolutePath}`);
    }
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

async function collectDir(
  absDir: string,
  relDir: string,
  out: SourceEntry[],
): Promise<void> {
  for (const name of (await readdir(absDir)).sort()) {
    if (isExcluded(name)) continue;
    const abs = join(absDir, name);
    const rel = relDir === "" ? name : `${relDir}/${name}`;
    const st = await lstat(abs);
    if (st.isSymbolicLink()) throw new Error(`sourceDigest: symlink: ${rel}`);
    if (st.isDirectory()) await collectDir(abs, rel, out);
    else if (st.isFile()) out.push({ relativePath: rel, bytes: await readRegular(abs) });
    else throw new Error(`sourceDigest: non-regular file: ${rel}`);
  }
}

/**
 * Canonical SHA-256 over every regular file under `rootDir`, keyed by its POSIX
 * path relative to `rootDir`. Symlinks and non-regular files are rejected.
 */
export async function coreTreeDigest(rootDir: string): Promise<string> {
  const root = resolve(rootDir);
  const rootStats = await lstat(root);
  if (rootStats.isSymbolicLink()) throw new Error(`sourceDigest: root is symlink: ${root}`);
  if (!rootStats.isDirectory()) throw new Error(`sourceDigest: root not a directory: ${root}`);

  const entries: SourceEntry[] = [];
  await collectDir(root, "", entries);
  entries.sort((a, b) =>
    Buffer.compare(Buffer.from(a.relativePath, "utf8"), Buffer.from(b.relativePath, "utf8")),
  );

  const hash = createHash("sha256");
  for (const entry of entries) {
    const pathBytes = Buffer.from(entry.relativePath, "utf8");
    const prefix = Buffer.alloc(PATH_LENGTH_BYTES);
    prefix.writeBigUInt64BE(BigInt(pathBytes.length), 0);
    hash.update(prefix);
    hash.update(pathBytes);
    hash.update(NUL);
    hash.update(entry.bytes);
  }
  return hash.digest("hex");
}

/** SHA-256 of one file's raw bytes (for donor/artifact provenance). */
export async function fileDigest(filePath: string): Promise<string> {
  const bytes = await readRegular(resolve(filePath));
  return createHash("sha256").update(bytes).digest("hex");
}
