#!/usr/bin/env node

/**
 * Redacts machine-local paths, private addresses and SSH identities from
 * evidence text without changing JSON structure. The function is deliberately
 * conservative: loopback addresses and certificate fingerprints are retained
 * because they are useful public evidence, while home paths, RFC1918 addresses
 * and `user@host` destinations are not needed to reproduce the experiment.
 */

import { readFile, readdir, stat, writeFile } from "node:fs/promises";
import { join, relative, resolve } from "node:path";

const TEXT_EXTENSIONS = new Set([".json", ".log", ".md", ".txt", ".jsonl"]);

const REPLACEMENTS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  { pattern: /\/Users\/[^/\s"'`,)\]}]+/gu, replacement: "<mac-home>" },
  { pattern: /\/home\/[^/\s"'`,)\]}]+/gu, replacement: "<linux-home>" },
  { pattern: /^(Darwin|Linux) \S+ (?=\d+\.)/gmu, replacement: "$1 <machine> " },
  { pattern: /\b[\w.-]+@[a-z][\w.-]*(?=[:\s"'])/giu, replacement: "<ssh-destination>" },
  {
    pattern: /\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b/gu,
    replacement: "<private-address>",
  },
];

function isTextFile(name: string): boolean {
  const dot = name.lastIndexOf(".");
  return dot > 0 && TEXT_EXTENSIONS.has(name.slice(dot).toLowerCase());
}

function redact(text: string, checkoutPath: string): string {
  let output = text.replaceAll(checkoutPath, "<checkout>");
  for (const { pattern, replacement } of REPLACEMENTS) {
    output = output.replace(pattern, replacement);
  }
  return output;
}

async function entriesRecursive(dir: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...(await entriesRecursive(path)));
    else if (entry.isFile() && isTextFile(entry.name)) found.push(path);
  }
  return found;
}

const inputDir = process.argv[2] ?? "evidence";
const evidenceDir = resolve(inputDir);
const cwd = process.cwd();
const changed: string[] = [];
for (const path of await entriesRecursive(evidenceDir)) {
  if ((await stat(path)).size > 32 * 1024 * 1024) continue;
  const before = await readFile(path, "utf8");
  const after = redact(before, cwd);
  if (before !== after) {
    await writeFile(path, after);
    changed.push(relative(cwd, path));
  }
}
console.log(
  JSON.stringify(
    { evidenceDir: relative(cwd, evidenceDir) || ".", sanitizedFiles: changed.sort() },
    null,
    2,
  ),
);
