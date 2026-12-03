/**
 * Shared harness for the Phase 2 core experiments: fresh disposable temp roots,
 * independent marker/effect capture, an assertion recorder, and an append-only
 * evidence writer. Owned by the core subagent. Node builtins + baseline dist only.
 */

import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  lstatSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";

/** Pinned baseline digest; parent audit rehashes it, these runners do not. */
export const BASELINE_DIGEST =
  "8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374";

export type Status =
  | "PASS"
  | "PARTIAL"
  | "FAIL"
  | "BLOCKED"
  | "NOT_RUN"
  | "NOT_SUPPORTED";

export interface Assertion {
  id: string;
  /** Human-readable expected invariant. */
  expect: string;
  /** What was actually observed (value, code, or short description). */
  actual: unknown;
  status: Status;
  profiles: string[];
  note?: string;
}

export interface Observation {
  id: string;
  kind: "fs-marker" | "sqlite-state" | "resolved-module" | "count" | "thrown";
  value: unknown;
}

export interface TempRoot {
  path: string;
  markerRoot: string;
}

/** Robust recursive delete (handles read-only 0444/0555 artifact trees). */
export function removeTree(dir: string): void {
  if (!dir || !existsSync(dir)) return;
  if (!resolve(dir).startsWith(join(resolve(tempBase()), "selfkernel-core-"))) {
    throw new Error("refuse cleanup outside owned core fixture prefix");
  }
  const fix = (p: string): void => {
    let st;
    try {
      st = lstatSync(p);
    } catch {
      return;
    }
    if (st.isSymbolicLink()) return;
    if (st.isDirectory()) {
      try {
        chmodSync(p, 0o755);
      } catch {
        /* ignore */
      }
      for (const name of safeReaddir(p)) fix(join(p, name));
    } else {
      try {
        chmodSync(p, 0o644);
      } catch {
        /* ignore */
      }
    }
  };
  fix(dir);
  rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
}

function safeReaddir(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

/** Base temp dir: honour an explicit TMPDIR, else the OS temp dir. */
function tempBase(): string {
  const base = process.env.TMPDIR && process.env.TMPDIR.length > 0
    ? join(process.env.TMPDIR, "opencode")
    : join(tmpdir(), "opencode");
  mkdirSync(base, { recursive: true });
  return base;
}

/**
 * Create a fresh disposable root. The returned `markerRoot` is where mediated
 * marker files land. Roots are tracked so `deleteAll` removes only what the
 * runner created.
 */
export function makeTempRoot(prefix: string): TempRoot {
  const path = mkdtempSync(join(tempBase(), `selfkernel-core-${prefix}-`));
  const markerRoot = join(path, "markers");
  mkdirSync(markerRoot, { recursive: true });
  return { path, markerRoot };
}

export class RootJar {
  private readonly roots: TempRoot[] = [];
  create(prefix: string): TempRoot {
    const root = makeTempRoot(prefix);
    this.roots.push(root);
    return root;
  }
  /** mkdir a plain subdirectory under a fresh root (e.g. a milestone sourceDir). */
  createDir(root: TempRoot, name: string): string {
    const dir = join(root.path, name);
    mkdirSync(dir, { recursive: true });
    return dir;
  }
  deleteAll(): void {
    for (const root of this.roots) removeTree(root.path);
    this.roots.length = 0;
  }
}

/** Independent effect capture: enumerate marker files under a marker root. */
export function captureMarkers(markerRoot: string): {
  count: number;
  names: string[];
} {
  const names = safeReaddir(markerRoot)
    .filter((n) => n.endsWith(".marker"))
    .sort();
  return { count: names.length, names };
}

/** Read one marker file's content bytes back from disk (independent). */
export function readMarker(markerRoot: string, actionId: string): string | null {
  const p = join(markerRoot, `${actionId}.marker`);
  return existsSync(p) ? readFileSync(p, "utf8") : null;
}

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export interface EnvRecord {
  node: string;
  platform: string;
  arch: string;
  runnerUser: string;
  evidenceDir: string;
  commands: string[];
  phase2CoreDigest: string;
}

export interface RunRecord {
  schema: string;
  runId: string;
  generatedAt: string;
  env: EnvRecord;
  baseline: { canonicalDigest: string; note: string };
  scope: string;
  limits: string[];
  observations: Observation[];
  assertions: Assertion[];
  summary: {
    pass: number;
    partial: number;
    fail: number;
    blocked: number;
    notRun: number;
    notSupported: number;
    overall: Status;
  };
  raw?: unknown;
}

export class Recorder {
  readonly observations: Observation[] = [];
  readonly assertions: Assertion[] = [];

  observe(id: string, kind: Observation["kind"], value: unknown): void {
    this.observations.push({ id, kind, value });
  }

  assert(a: Assertion): void {
    if (!a || typeof a !== "object" || typeof a.id !== "string" || !("status" in a)) {
      throw new Error(
        `Recorder.assert requires an Assertion object; got ${JSON.stringify(a)}. Use assertEq/assertFlag/assertNotSupported for positional checks.`,
      );
    }
    this.assertions.push(a);
  }

  assertEq(
    id: string,
    expect: string,
    actual: unknown,
    expectedValue: unknown,
    profiles: string[],
    note?: string,
  ): boolean {
    const ok = JSON.stringify(actual) === JSON.stringify(expectedValue);
    this.assert({
      id,
      expect,
      actual,
      status: ok ? "PASS" : "FAIL",
      profiles,
      note: ok ? note : `${note ? note + "; " : ""}expected ${JSON.stringify(expectedValue)}`,
    });
    return ok;
  }

  /** PASS when `ok`, FAIL otherwise; used when the check is a predicate, not equality. */
  assertFlag(
    id: string,
    expect: string,
    actual: unknown,
    ok: boolean,
    profiles: string[],
    note?: string,
  ): boolean {
    this.assert({
      id,
      expect,
      actual,
      status: ok ? "PASS" : "FAIL",
      profiles,
      note: ok ? note : `${note ? note + "; " : ""}assertion did not hold`,
    });
    return ok;
  }

  /** Record an investigated boundary the reference facade does not enforce. */
  assertNotSupported(
    id: string,
    expect: string,
    actual: unknown,
    profiles: string[],
    note: string,
  ): void {
    this.assert({ id, expect, actual, status: "NOT_SUPPORTED", profiles, note });
  }

  rollup(): RunRecord["summary"] {
    const s = {
      pass: 0,
      partial: 0,
      fail: 0,
      blocked: 0,
      notRun: 0,
      notSupported: 0,
      overall: "PASS" as Status,
    };
    for (const a of this.assertions) {
      if (a.status === "PASS") s.pass++;
      else if (a.status === "PARTIAL") s.partial++;
      else if (a.status === "FAIL") s.fail++;
      else if (a.status === "BLOCKED") s.blocked++;
      else if (a.status === "NOT_RUN") s.notRun++;
      else if (a.status === "NOT_SUPPORTED") s.notSupported++;
    }
    s.overall =
      s.fail > 0
        ? "FAIL"
        : s.blocked > 0
          ? "BLOCKED"
          : s.partial > 0
            ? "PARTIAL"
            : s.notSupported > 0 || s.notRun > 0
              ? "PARTIAL"
              : "PASS";
    return s;
  }
}

/**
 * Append-only evidence writer. Never overwrites: picks the next `.run<K>` token.
 * Returns the absolute path written. Only touches the given evidence dir.
 */
export function writeEvidence(
  evidenceDir: string,
  baseName: string,
  record: RunRecord,
): string {
  mkdirSync(evidenceDir, { recursive: true });
  let k = 1;
  const text = JSON.stringify(record, evidenceReplacer, 2) + "\n";
  for (;;) {
    const file = join(evidenceDir, `${baseName}.run${k}.json`);
    try { writeFileSync(file, text, { encoding: "utf8", flag: "wx", mode: 0o600 }); return file; }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      k++;
    }
  }
}

/** Redact publication metadata recursively; never claim it authenticates input. */
export function evidenceReplacer(key: string, value: unknown): unknown {
  if (key === "evidenceDir") return "<phase2-evidence>";
  if (typeof value !== "string") return value;
  return value.replace(/\/(?:Users|home)\/[^\s"']+/gu, "<local-path>")
    .replace(/\/(?:private\/)?var\/folders\/[^\s"']+/gu, "<temporary-path>");
}

export function isPersonalPath(p: string): boolean {
  const home = process.env.HOME ?? userInfo().homedir ?? "";
  return home !== "" && p.startsWith(home);
}

/** Rewrite any personal absolute path to a portable label. */
export function relocate(p: string, roots: Array<[string, string]>): string {
  for (const [abs, label] of roots) {
    if (p === abs) return label;
    if (p.startsWith(abs + "/")) return label + "/" + relative(abs, p);
  }
  return p;
}

/** Convert a file: URL to a relocated, portable path (no personal home). */
export function urlToRelPath(
  url: string,
  roots: Array<[string, string]>,
): string {
  if (!url.startsWith("file://")) return url; // e.g. node:* handled by caller
  const abs = decodeURIComponent(url.replace(/^file:\/\//, ""));
  return relocate(abs, roots);
}

export function codeOf(error: unknown): string {
  if (error && typeof error === "object" && "code" in error) {
    const c = (error as { code?: unknown }).code;
    if (typeof c === "string") return c;
  }
  if (error instanceof Error) return error.name || "Error";
  return "unknown";
}

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function safeBasenameRun(): string {
  // stable-ish run label; not a timestamp dependency for ordering
  return new Date().toISOString();
}

export const NOOP = (): void => {};

export function jsonClone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export function dirnameOf(p: string): string {
  return dirname(p);
}

export function baseNameOf(p: string): string {
  return basename(p);
}
