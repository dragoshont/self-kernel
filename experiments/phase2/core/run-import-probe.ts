/** Reproducible, scrubbed child probe. No model or CLI invocation. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { root, sources, record } from "../common.ts";
import { RootJar, urlToRelPath } from "./lib/harness.ts";
import { coreTreeDigest } from "./lib/digest.ts";

const jar = new RootJar();
const temp = jar.create("import-redaction");
try {
  const log = join(temp.path, "resolve.jsonl");
  const stdout = execFileSync(process.execPath, ["experiments/phase2/core/probe-entry.mjs"], {
    cwd: root, encoding: "utf8", timeout: 15000,
    env: { PATH: process.env.PATH ?? "", TMPDIR: process.env.TMPDIR ?? "", HOME: temp.path,
      XDG_CONFIG_HOME: join(temp.path, "config"), XDG_DATA_HOME: join(temp.path, "data"),
      XDG_CACHE_HOME: join(temp.path, "cache"), XDG_STATE_HOME: join(temp.path, "state"), PROBE_LOG: log },
  });
  const child = JSON.parse(stdout);
  const raw = readFileSync(log, "utf8").trim().split("\n").map(line => JSON.parse(line));
  const labels: Array<[string, string]> = [[resolve(root, "../self-kernel"), "<baseline>"], [root, "<worktree>"]];
  const modules = [...new Set(raw.map((row: any) => urlToRelPath(row.url, labels)))].sort();
  const forbidden = modules.filter(path => /@earendil-works\/pi|@opencode\/|node_modules\/(?:openai|@anthropic-ai|@google\/genai)|packages\/cli\//u.test(path));
  assert.equal(child.ok, true);
  assert.equal(forbidden.length, 0);
  assert(modules.includes("node:sqlite"));
  assert.equal(child.entryUrl, "<baseline>/packages/kernel/dist/index.js");
  await record("core-import-after-redaction-01.json", { experiment: "phase2-core-import-after-recorder-correction", result: "PASS",
    recordedAt: new Date().toISOString(), environment: { node: process.version, platform: process.platform, arch: process.arch },
    source: await sources(["experiments/phase2/core/run-import-probe.ts", "experiments/phase2/core/probe-entry.mjs",
      "experiments/phase2/core/probe-loader.mjs", "experiments/phase2/core/lib/harness.ts"]),
    phase2CoreDigest: await coreTreeDigest(join(root, "experiments/phase2/core")),
    child, modules, forbidden, modelCalls: 0, credentialEnvironmentCopied: false,
    scope: "bare reference core import graph plus publication-redaction regression; no CLI/provider/agent invocation" });
} finally { jar.deleteAll(); }
