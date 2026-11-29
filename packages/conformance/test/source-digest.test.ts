/**
 * Tests for `scripts/source-digest.ts` — canonical cross-platform source
 * digest. Uses temporary fixture trees; never touches the repository itself.
 */
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  SOURCE_INCLUDES,
  sourceDigest,
} from "../../../scripts/source-digest.js";

/** Minimal source-of-truth skeleton satisfying every SOURCE_INCLUDES entry. */
const SKELETON: ReadonlyArray<readonly [string, string]> = [
  ["package.json", '{\n  "name": "fixture",\n  "version": "0.0.0"\n}\n'],
  [
    "package-lock.json",
    '{\n  "name": "fixture",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n  "packages": {}\n}\n',
  ],
  ["tsconfig.base.json", '{\n  "compilerOptions": { "strict": true }\n}\n'],
  ["tsconfig.json", '{\n  "files": []\n}\n'],
  ["vitest.config.ts", "export default {};\n"],
  ["packages/kernel/src/index.ts", "export const answer = 42;\n"],
  ["scripts/source-digest.ts", "// fixture copy of the digest utility\n"],
];

const tempDirs: string[] = [];

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "source-digest-test-"));
  tempDirs.push(dir);
  return dir;
}

async function writeFileAt(
  root: string,
  relativePosixPath: string,
  content: string | Uint8Array,
): Promise<void> {
  const target = join(root, ...relativePosixPath.split("/"));
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, content);
}

async function makeFixture(
  order: ReadonlyArray<readonly [string, string]> = SKELETON,
): Promise<string> {
  const dir = await makeTempDir();
  for (const [relativePath, content] of order) {
    await writeFileAt(dir, relativePath, content);
  }
  return dir;
}

describe("SOURCE_INCLUDES", () => {
  it("lists exactly the source-of-truth paths, POSIX-style, excluding docs/evidence", () => {
    expect(SOURCE_INCLUDES).toEqual([
      "package.json",
      "package-lock.json",
      "tsconfig.base.json",
      "tsconfig.json",
      "vitest.config.ts",
      "packages",
      "scripts",
    ]);
    expect(SOURCE_INCLUDES).not.toContain("docs");
    expect(SOURCE_INCLUDES).not.toContain("evidence");
    for (const entry of SOURCE_INCLUDES) expect(entry).not.toContain("\\");
  });
});

describe("sourceDigest", () => {
  it("(a) produces the same digest for the same files created in different order", async () => {
    const forward = await makeFixture(SKELETON);
    const reverse = await makeFixture([...SKELETON].reverse());

    const digestForward = await sourceDigest(forward);
    const digestReverse = await sourceDigest(reverse);

    expect(digestForward).toBe(digestReverse);
    expect(digestForward).toMatch(/^[0-9a-f]{64}$/);
  });

  it("(b) produces a different digest when any source byte changes", async () => {
    const dir = await makeFixture();
    const before = await sourceDigest(dir);

    await writeFileAt(dir, "packages/kernel/src/index.ts", "export const answer = 43;\n");
    const after = await sourceDigest(dir);
    expect(after).not.toBe(before);

    await writeFileAt(dir, "scripts/extra.ts", "\u0000binary\u0000byte\u0001\n");
    expect(await sourceDigest(dir)).not.toBe(after);
  });

  it("treats CRLF and LF as different bytes (no newline normalization)", async () => {
    const lf = await makeTempDir();
    const crlf = await makeTempDir();
    for (const [relativePath, content] of SKELETON) {
      await writeFileAt(lf, relativePath, content);
      await writeFileAt(crlf, relativePath, content);
    }
    await writeFileAt(lf, "packages/kernel/src/index.ts", Buffer.from("a\nb\n"));
    await writeFileAt(crlf, "packages/kernel/src/index.ts", Buffer.from("a\r\nb\r\n"));

    expect(await sourceDigest(lf)).not.toBe(await sourceDigest(crlf));
  });

  it("(c) rejects symlinks inside included trees", async () => {
    const dir = await makeFixture();

    // Symlinked file.
    await writeFileAt(dir, "packages/kernel/real.txt", "real\n");
    await symlink(
      join(dir, "packages", "kernel", "real.txt"),
      join(dir, "packages", "kernel", "link.txt"),
    );
    await expect(sourceDigest(dir)).rejects.toThrow(/symlink/i);

    // Symlinked directory.
    await rm(join(dir, "packages", "kernel", "link.txt"));
    await symlink(
      join(dir, "packages", "kernel"),
      join(dir, "packages", "linked-dir"),
    );
    await expect(sourceDigest(dir)).rejects.toThrow(/symlink/i);
  });

  it("(d) ignores excluded evidence/dist files, tsbuildinfo, node_modules, .git, .demo state", async () => {
    const dir = await makeFixture();
    const before = await sourceDigest(dir);

    // Excluded artifacts created afterwards must not affect the digest.
    await writeFileAt(dir, "evidence/latest.json", '{"ok":true}\n');
    await writeFileAt(dir, "docs/notes.md", "documentation\n");
    await writeFileAt(dir, "packages/kernel/dist/index.js", "export const answer = 42;\n");
    await writeFileAt(dir, "packages/kernel/dist/nested/deep.js", "// generated\n");
    await writeFileAt(dir, "packages/kernel/dist/.tsbuildinfo", "{}");
    await writeFileAt(dir, "packages/kernel/tsconfig.tsbuildinfo", "{}");
    await writeFileAt(dir, "packages/conformance/tsconfig.tsbuildinfo", "{}");
    await writeFileAt(dir, "packages/kernel/node_modules/dep/index.js", "module.exports = 1;\n");
    await writeFileAt(dir, "node_modules/leftover/index.js", "module.exports = 1;\n");
    await writeFileAt(dir, "packages/kernel/.git/config", "[core]\n");
    await writeFileAt(dir, ".git/HEAD", "ref: refs/heads/main\n");
    await writeFileAt(dir, ".demo/state.json", "{}\n");
    await writeFileAt(dir, ".demo-run/kernel.db", "runtime\n");
    await writeFileAt(dir, "scripts/.self-kernel-demo-worker/state", "runtime\n");
    await writeFileAt(dir, "packages/kernel/coverage/lcov.info", "TN:\n");
    await writeFileAt(dir, "packages/conformance/test-results/out.json", "{}\n");
    await writeFileAt(dir, "packages/kernel/kernel.db", "runtime sqlite\n");
    await writeFileAt(dir, "packages/kernel/kernel.db-wal", "wal\n");
    await writeFileAt(dir, "packages/kernel/.DS_Store", "junk\n");

    expect(await sourceDigest(dir)).toBe(before);

    // Mutating excluded files still must not affect the digest.
    await writeFileAt(dir, "evidence/latest.json", '{"ok":false}\n');
    await writeFileAt(dir, "packages/kernel/dist/index.js", "export const answer = 999;\n");
    await writeFileAt(dir, "packages/kernel/dist/.tsbuildinfo", '{"x":1}');
    await writeFileAt(dir, "evidence/extra.log", "more\n");
    expect(await sourceDigest(dir)).toBe(before);
  });

  it("still detects byte changes in included files named like nothing excluded", async () => {
    const dir = await makeFixture();
    await writeFileAt(dir, "packages/kernel/dist-not-excluded.txt", "a\n");
    const before = await sourceDigest(dir);
    await writeFileAt(dir, "packages/kernel/dist-not-excluded.txt", "b\n");
    expect(await sourceDigest(dir)).not.toBe(before);
  });

  it("is insensitive to archive mtime (hashes names and bytes only)", async () => {
    const dir = await makeFixture();
    const before = await sourceDigest(dir);
    // Recreating an identical file changes mtime but not content.
    await writeFileAt(dir, "packages/kernel/src/index.ts", "export const answer = 42;\n");
    expect(await sourceDigest(dir)).toBe(before);
  });
});
