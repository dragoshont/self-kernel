/** Shared recognizers for checked-out, staged, and companion evidence. */
import { execFile } from "node:child_process";
import { readFile, readdir, stat } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { basename, join } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const LIMIT = 32 * 1024 * 1024;
export const CHECKOUT_PLACEHOLDER = "<checkout>";

export const PII_PATTERNS = [
  { label: "macOS home path", pattern: /\/Users\/(?!(?:user|example)(?:\b|\/))[A-Za-z0-9._-]+/u },
  { label: "Linux home path", pattern: /\/home\/(?!(?:user|example)(?:\b|\/))[A-Za-z0-9._-]+/u },
  { label: "RFC1918 address", pattern: /\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b/u },
  { label: "SSH user@host destination", pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[a-z]{2,}\b/u },
  { label: "private host domain", pattern: new RegExp("[a-z0-9-]+\\." + "ho" + "nt\\.[a-z]", "u") },
  { label: "private key material", pattern: /-----BEGIN (?:[A-Z ])*PRIVATE KEY-----/u },
  { label: "token-shaped string", pattern: /\b(?:npm_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/u },
];

export interface PrivacyScanResult {
  source: string;
  scanned: number;
  skipped: number;
  findings: string[];
}

function scanResult(source: string): PrivacyScanResult {
  return { source, scanned: 0, skipped: 0, findings: [] };
}

function scanText(result: PrivacyScanResult, path: string, text: string): void {
  result.scanned += 1;
  const hiddenPath = /[\x00-\x1f\x7f]/u.test(path) || PII_PATTERNS.some(({ pattern }) => pattern.test(path));
  const location = hiddenPath ? "<path withheld>" : path;
  if (hiddenPath) result.findings.push(`privacy: ${result.source} ${location}: sensitive filename`);
  for (const { label, pattern } of PII_PATTERNS) {
    if (basename(path) === "package-lock.json" && label === "SSH user@host destination") continue;
    const match = pattern.exec(text);
    if (match) {
      const line = text.slice(0, match.index).split("\n").length;
      result.findings.push(`privacy: ${result.source} ${location}:${line}: ${label}`);
    }
  }
}

export function privacyFailureLines(findings: readonly string[]): string[] {
  const limit = 60;
  return findings.length <= limit ? [...findings] :
    [...findings.slice(0, limit), `privacy: ${findings.length - limit} further findings`];
}

export function redactLocalPaths(text: string, roots: readonly string[]): string {
  for (const path of [...roots, process.cwd(), homedir(), tmpdir()].sort((a, b) => b.length - a.length)) {
    if (path.length > 1) text = text.split(path).join(CHECKOUT_PLACEHOLDER);
  }
  return text.replace(/\/(?:Users|home)\/[A-Za-z0-9._-]+/gu, "<home>");
}

async function scanFiles(root: string, result: PrivacyScanResult, workingTree: boolean, directory = ""): Promise<void> {
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    if (workingTree && ["node_modules", ".git", "dist"].includes(entry.name)) continue;
    const relative = join(directory, entry.name);
    const path = join(root, relative);
    if (entry.isDirectory()) {
      await scanFiles(root, result, workingTree, relative);
    } else if (entry.isFile()) {
      if (workingTree && !/^Dockerfile(?:\.|$)/u.test(entry.name) &&
        !/\.(?:json|log|md|txt|ts|js|cjs|mjs|ya?ml|sh)$/iu.test(entry.name)) continue;
      if ((await stat(path)).size > LIMIT) throw new Error("publication file exceeds scan limit");
      const bytes = await readFile(path);
      if (!bytes.includes(0)) scanText(result, relative, bytes.toString("utf8"));
      else result.skipped += 1;
    } else if (!workingTree) {
      throw new Error("external evidence contains a non-regular file");
    }
  }
}

export async function scanWorkingTree(root: string): Promise<PrivacyScanResult> {
  const result = scanResult("working tree");
  await scanFiles(root, result, true);
  return result;
}

export async function scanDirectory(root: string, source: string): Promise<PrivacyScanResult> {
  const result = scanResult(source);
  await scanFiles(root, result, false);
  return result;
}

/** Use index object IDs so neither a working-tree edit nor a deletion hides staged bytes. */
export async function scanStagedIndex(repo: string, source: string): Promise<PrivacyScanResult> {
  const git = async (...argv: string[]): Promise<Buffer> => (await execFileAsync("git", ["-C", repo, ...argv], {
    encoding: "buffer", maxBuffer: LIMIT, timeout: 15_000,
  })).stdout;
  const result = scanResult(source);
  const listing = await git("ls-files", "--stage", "-z");
  for (const entry of listing.toString("utf8").split("\0").filter(Boolean)) {
    const tab = entry.indexOf("\t");
    const metadata = /^(\d{6}) ([0-9a-f]{40}|[0-9a-f]{64}) 0$/u.exec(entry.slice(0, tab));
    if (!metadata || tab < 0) throw new Error("invalid or unresolved publication index entry");
    const [, mode, oid] = metadata;
    const path = entry.slice(tab + 1);
    if (mode === "160000") {
      result.skipped += 1; // gitlink carries no file content
      continue;
    }
    const bytes = await git("cat-file", "blob", oid!);
    if (!bytes.includes(0)) scanText(result, path, bytes.toString("utf8"));
    else result.skipped += 1;
  }
  return result;
}
