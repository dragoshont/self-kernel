import { readFile, readdir } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { hash, jsonHash } from "../common.ts";

/** Hash all consumed first-party compiled JS, not just a re-export barrel. */
export async function firstPartyRuntimeFingerprint() {
  const files: Record<string, string> = {};
  for (const [specifier, prefix] of [["@self/kernel", "packages/kernel/dist"], ["@self/contracts", "packages/contracts/dist"]] as const) {
    const base = dirname(fileURLToPath(import.meta.resolve(specifier)));
    const walk = async (directory: string) => {
      for (const entry of await readdir(directory, { withFileTypes: true })) {
        const path = join(directory, entry.name);
        if (entry.isDirectory()) await walk(path);
        else if (entry.isFile() && entry.name.endsWith(".js")) files[prefix + "/" + relative(base, path)] = hash(await readFile(path));
      }
    };
    await walk(base);
  }
  const sorted = Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)));
  return { digest: jsonHash(sorted), files: sorted, scope: "first-party kernel/contracts compiled JS; third-party closure remains lockfile-scoped" };
}
