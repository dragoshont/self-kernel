#!/usr/bin/env node
/**
 * Canonical cross-platform source digest for the reference kernel.
 *
 * Computes a lowercase SHA-256 hex digest over exactly the source-of-truth
 * paths listed in {@link SOURCE_INCLUDES}, hashed as a canonical sorted
 * sequence. Each file contributes one element:
 *
 *   <8-byte big-endian unsigned integer: byte length of the POSIX relative path>
 *   <relative POSIX path, UTF-8>
 *   0x00 (NUL separator)
 *   <raw file bytes, exactly as stored; no newline or encoding normalization>
 *
 * "Path length fixed" means the length prefix always occupies 8 bytes.
 * Entries are sorted canonically by ascending UTF-8 byte order of the relative
 * POSIX path. No archive mtime, file mode, uid, or platform metadata is hashed,
 * so identical bytes and names produce an identical digest on any platform.
 * File contents must be byte-identical across platforms; CRLF vs LF changes
 * the digest.
 *
 * Included paths (relative to `root`, POSIX separators in {@link SOURCE_INCLUDES}):
 * package.json, package-lock.json, tsconfig.base.json, tsconfig.json,
 * vitest.config.ts, the full `packages/` tree, and `scripts/` (including this
 * file itself).
 *
 * Excluded at any depth inside included trees: any `dist/`, generated
 * `*.tsbuildinfo`, test runtime artifacts (coverage/.nyc_output/.vitest,
 * test-results/test-output, `__snapshots__`, `*.snap`, `*.log`, runtime SQLite
 * state such as `*.db`/`*.sqlite*`, `*.db-(wal|shm|journal)`, `.DS_Store`),
 * `node_modules`, `.git`, any `evidence`, any `docs`, and any `.demo` /
 * `.demo-*` / `.self-kernel-demo-*` state. `docs` and `evidence` are never
 * source-of-truth inputs. Missing included paths are skipped; `root` itself
 * must exist.
 *
 * Symlinks are rejected: any symlink encountered in an included tree (or an
 * included root, or `root` itself) throws. Non-regular files (sockets, FIFOs,
 * devices) throw. Files are opened with O_NOFOLLOW where available to avoid
 * following a symlink swapped in after inspection. Only Node.js builtins are
 * used; no external dependencies.
 */

import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Explicit source-of-truth paths hashed for cross-platform evidence, as
 * canonical POSIX paths relative to the repository root. Only these paths are
 * hashed; everything else (including `docs`, `evidence`, `node_modules`,
 * `.git`, `.demo*`, `dist`, `*.tsbuildinfo`) is excluded.
 */
export const RUNTIME_SOURCE_INCLUDES = [
  "package.json",
  "package-lock.json",
  "tsconfig.base.json",
  "tsconfig.json",
  "vitest.config.ts",
  "packages",
] as const;

export const SOURCE_INCLUDES = [
  ...RUNTIME_SOURCE_INCLUDES,
  "scripts",
] as const;

/** Default root: the repository containing this script. */
const repositoryRoot = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
);

/** Fixed width, in bytes, of the big-endian unsigned path-length prefix. */
const PATH_LENGTH_BYTES = 8;

/** NUL separator between the relative path and file bytes. */
const NUL = Buffer.from([0x00]);

/** Names pruned at any depth inside included trees. */
const EXCLUDED_NAMES = new Set([
  // Source control and dependency state.
  ".git",
  "node_modules",
  // Build outputs.
  "dist",
  // Never source-of-truth for this digest.
  "docs",
  "evidence",
  // Test runtime artifacts.
  "coverage",
  ".nyc_output",
  ".vitest",
  "test-results",
  "test-output",
  "__snapshots__",
  ".turbo",
  ".cache",
  // Platform cruft.
  ".DS_Store",
]);

/** File-name suffixes pruned at any depth. */
const EXCLUDED_SUFFIXES = [
  ".tsbuildinfo",
  ".snap",
  ".log",
  ".sqlite",
  ".sqlite3",
  ".db",
  ".db-wal",
  ".db-shm",
  ".db-journal",
  ".sqlite-wal",
  ".sqlite-shm",
  ".sqlite-journal",
];

interface SourceEntry {
  /** Canonical relative POSIX path (forward slashes, no leading ./). */
  readonly relativePath: string;
  /** Raw file bytes, exactly as stored. */
  readonly bytes: Uint8Array;
}

/**
 * Recursively hash the canonical source-of-truth tree under `root`.
 * Returns lowercase SHA-256 hex. Rejects symlinks and non-regular files.
 */
export async function sourceDigest(
  root = repositoryRoot,
  includes: readonly string[] = SOURCE_INCLUDES,
): Promise<string> {
  const rootPath = resolve(root);
  const rootStats = await lstat(rootPath);
  if (rootStats.isSymbolicLink()) {
    throw new Error(`sourceDigest: root is a symlink: ${rootPath}`);
  }
  if (!rootStats.isDirectory()) {
    throw new Error(`sourceDigest: root is not a directory: ${rootPath}`);
  }

  const entries: SourceEntry[] = [];
  for (const include of includes) {
    await collectInclude(rootPath, include, entries);
  }

  // Canonical order: ascending UTF-8 byte order of relative POSIX path.
  entries.sort((a, b) =>
    Buffer.compare(
      Buffer.from(a.relativePath, "utf8"),
      Buffer.from(b.relativePath, "utf8"),
    ),
  );

  const hash = createHash("sha256");
  for (const entry of entries) {
    const pathBytes = Buffer.from(entry.relativePath, "utf8");
    const lengthPrefix = Buffer.alloc(PATH_LENGTH_BYTES);
    lengthPrefix.writeBigUInt64BE(BigInt(pathBytes.length), 0);
    hash.update(lengthPrefix);
    hash.update(pathBytes);
    hash.update(NUL);
    hash.update(entry.bytes);
  }
  return hash.digest("hex");
}

async function collectInclude(
  rootPath: string,
  include: string,
  out: SourceEntry[],
): Promise<void> {
  const relativePath = include;
  const absolutePath = join(rootPath, ...include.split("/"));

  let stats;
  try {
    stats = await lstat(absolutePath);
  } catch (error) {
    if (isNotFound(error)) return; // missing includes are skipped
    throw error;
  }

  if (stats.isSymbolicLink()) {
    throw new Error(
      `sourceDigest: symlink rejected at included path: ${relativePath}`,
    );
  }

  if (stats.isDirectory()) {
    await collectDirectory(absolutePath, relativePath, out);
    return;
  }

  if (!stats.isFile()) {
    throw new Error(
      `sourceDigest: non-regular file rejected at included path: ${relativePath}`,
    );
  }

  out.push({
    relativePath,
    bytes: await readRegularFile(absolutePath, relativePath),
  });
}

async function collectDirectory(
  absoluteDir: string,
  relativeDir: string,
  out: SourceEntry[],
): Promise<void> {
  // Sort names for determinism; final canonical sort happens afterwards.
  const names = (await readdir(absoluteDir)).sort();
  for (const name of names) {
    if (isExcludedName(name)) continue;
    const absoluteChild = join(absoluteDir, name);
    const relativeChild =
      relativeDir === "" ? name : `${relativeDir}/${name}`;

    const stats = await lstat(absoluteChild);
    if (stats.isSymbolicLink()) {
      throw new Error(
        `sourceDigest: symlink rejected: ${relativeChild}`,
      );
    }
    if (stats.isDirectory()) {
      await collectDirectory(absoluteChild, relativeChild, out);
      continue;
    }
    if (!stats.isFile()) {
      throw new Error(
        `sourceDigest: non-regular file rejected: ${relativeChild}`,
      );
    }
    out.push({
      relativePath: relativeChild,
      bytes: await readRegularFile(absoluteChild, relativeChild),
    });
  }
}

/** Read raw bytes from a regular file without following symlinks. */
async function readRegularFile(
  absolutePath: string,
  relativePath: string,
): Promise<Uint8Array> {
  const noFollow =
    typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0;
  let handle;
  try {
    handle = await open(absolutePath, constants.O_RDONLY | noFollow);
  } catch (error) {
    throw new Error(
      `sourceDigest: cannot open regular file ${relativePath}: ${errorMessage(error)}`,
      { cause: error },
    );
  }
  try {
    const stats = await handle.stat();
    if (!stats.isFile() || stats.isSymbolicLink()) {
      throw new Error(
        `sourceDigest: non-regular file or symlink rejected: ${relativePath}`,
      );
    }
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

function isExcludedName(name: string): boolean {
  if (EXCLUDED_NAMES.has(name)) return true;
  // Any `.demo` state: `.demo`, `.demo-*`, `.demo-run`, `.self-kernel-demo-*`.
  if (name.startsWith(".demo")) return true;
  if (name.startsWith(".self-kernel-demo-")) return true;
  // Generated test/build state such as `*.tsbuildinfo`, `*.snap`, `*.db-wal`.
  for (const suffix of EXCLUDED_SUFFIXES) {
    if (name.endsWith(suffix)) return true;
  }
  return false;
}

function isNotFound(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { code?: unknown }).code === "ENOENT"
  );
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
