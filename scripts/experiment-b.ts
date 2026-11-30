#!/usr/bin/env node
/**
 * Experiment B entry point.
 *
 * Runs three matched gated-versus-ungated pairs against the real SQLite-backed
 * kernel and prints one sanitized JSON record on stdout. Exit status is 0 only
 * when every invariant in the record passes; a failing invariant exits 1 with
 * the failing entries included. Nothing is skipped or downgraded on failure.
 *
 * Each trial's disposable state directory is named deterministically from its pair
 * and arm (`self-kernel-exp-b-<run id>-<arm>` under the temp root) rather than by a
 * random suffix. Fields that still vary between runs, signed-payload review ids
 * among them, are listed in the record's `design.nondeterministicFields`; the record
 * does not claim byte-identical output.
 *
 * Usage:
 *   npx tsx scripts/experiment-b.ts [--pairs 3] [--keep-state]
 */

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { SOURCE_INCLUDES, sourceDigest } from "./source-digest.js";
import { runExperimentB, type ExperimentBResult } from "./experiment-b-runner.js";

const root = resolve(import.meta.dirname, "..");

function parseArgs(argv: string[]): { pairs: number; keepState: boolean; help: boolean } {
  const parsed = { pairs: 3, keepState: false, help: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--pairs") {
      const value = Number(argv[(index += 1)]);
      if (!Number.isInteger(value) || value < 1) {
        throw new Error(`--pairs expects a positive integer, got ${String(argv[index])}`);
      }
      parsed.pairs = value;
    } else if (arg === "--keep-state") {
      parsed.keepState = true;
    } else if (arg === "--help" || arg === "-h") {
      parsed.help = true;
    } else {
      throw new Error(`unknown argument ${String(arg)}`);
    }
  }
  return parsed;
}

const args = parseArgs(process.argv.slice(2));
if (args.help) {
  process.stdout.write(
    "usage: npx tsx scripts/experiment-b.ts [--pairs <n>] [--keep-state]\n" +
      "  runs matched gated versus explicitly-ungated protected-transition trials\n" +
      "  and prints one sanitized JSON record on stdout\n",
  );
  process.exit(0);
}

/**
 * Records which kernel build the fixture actually loaded. Node resolves the
 * workspace packages to their built entry points, so the record names the file
 * and hashes it instead of implying that the digest below covers only what ran.
 */
async function moduleProvenance(): Promise<ExperimentBResult["provenance"]> {
  const resolvedModules: Record<string, string> = {};
  const resolvedModuleDigests: Record<string, string> = {};
  for (const specifier of ["@self/kernel", "@self/contracts"]) {
    const url = import.meta.resolve(specifier, import.meta.url);
    const path = fileURLToPath(url);
    if (!existsSync(path)) {
      throw new Error(
        `${specifier} resolves to ${relative(root, path)}, which does not exist. ` +
          "Run `npm run build` before the fixture.",
      );
    }
    resolvedModules[specifier] = relative(root, path).split("\\").join("/");
    resolvedModuleDigests[specifier] = createHash("sha256")
      .update(await readFile(path))
      .digest("hex");
  }
  return {
    sourceDigest: await sourceDigest(root),
    sourceDigestAlgorithm: "sha256 canonical paths+raw bytes",
    sourceDigestIncludes: [...SOURCE_INCLUDES],
    resolvedModules,
    resolvedModuleDigests,
    provenanceNote:
      "sourceDigest hashes the checked-out source of truth (packages and scripts, including this fixture); resolvedModuleDigests hashes the built entry points the process actually imported",
  };
}

/** Publication copies must not carry machine-local paths. */
function sanitize(value: unknown): unknown {
  const checkout = root.endsWith("/") ? root : `${root}/`;
  const temp = tmpdir().endsWith("/") ? tmpdir() : `${tmpdir()}/`;
  return JSON.parse(
    JSON.stringify(value, (_key, item: unknown) => {
      if (typeof item !== "string") return item;
      let text = item.split(checkout).join("<checkout>/").split(temp).join("<tmp>/");
      text = text
        .replace(/\/Users\/[^/\s"'`,)\]}]+/gu, "<home>")
        .replace(/\/home\/[^/\s"'`,)\]}]+/gu, "<home>");
      return text;
    }),
  );
}

function assertSanitized(text: string): void {
  const leaks = [root, tmpdir(), "/Users/", "/home/"].filter(
    (needle) => needle.length > 0 && text.includes(needle),
  );
  if (leaks.length > 0) {
    throw new Error(`stdout sanitization failed for: ${leaks.join(", ")}`);
  }
}

const provenance = await moduleProvenance();
const result = sanitize(
  await runExperimentB({ pairs: args.pairs, keepState: args.keepState, provenance }),
) as ExperimentBResult;
const failures = result.invariants.filter((invariant) => !invariant.passed);
const text = `${JSON.stringify({ ...result, failingInvariants: failures }, null, 2)}\n`;
assertSanitized(text);
process.stdout.write(text);
// A failed invariant is a failed experiment: report it and fail the process.
process.exitCode = result.result === "PASSED" && failures.length === 0 ? 0 : 1;
if (result.result !== "PASSED") {
  process.stderr.write(
    `experiment B failed invariants: ${failures.map((f) => f.id).join(", ")}\n`,
  );
}
