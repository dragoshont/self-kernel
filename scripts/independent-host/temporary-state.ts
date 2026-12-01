import { chmod, lstat, mkdir, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const allocated = new Set<string>();

export async function freshFixtureDirectory(): Promise<string> {
  const parent = join(tmpdir(), "opencode");
  await mkdir(parent, { recursive: true });
  const directory = await mkdtemp(join(parent, "self-independent-publisher-"));
  allocated.add(directory);
  return directory;
}

/** Only for a freshFixtureDirectory() result owned by this fixture. */
export async function removeFixtureDirectory(directory: string): Promise<void> {
  if (!allocated.has(directory) || !directory.startsWith(join(tmpdir(), "opencode", "self-independent-publisher-"))) {
    throw new Error("refusing cleanup of a directory not allocated by this fixture");
  }
  // The reference public snapshot API creates read-only fixture directories.
  // Change ONLY directory permissions in our disposable tree; do not follow links.
  const writableDirectories = async (path: string): Promise<void> => {
    const info = await lstat(path);
    if (!info.isDirectory() || info.isSymbolicLink()) return;
    await chmod(path, 0o700);
    for (const entry of await readdir(path)) await writableDirectories(join(path, entry));
  };
  await writableDirectories(directory);
  await rm(directory, { recursive: true, force: true });
  allocated.delete(directory);
}
