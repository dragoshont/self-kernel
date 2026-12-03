import assert from "node:assert/strict";
import { readFileSync, symlinkSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { fresh, removeOwned, record, sources } from "../common.ts";
import { RootJar, evidenceReplacer, writeEvidence } from "../core/lib/harness.ts";

const own = await fresh("privacy-control");
const jar = new RootJar();
try {
  const path = "/" + ["Users", "synthetic-private-user", "fixture", "record.json"].join("/");
  const input: any = { env: { evidenceDir: path }, raw: { childSummary: { entryUrl: "file://" + path } },
    assertions: [{ id: "fixed-negative", status: "FAIL", actual: 0 }], summary: { overall: "FAIL", fail: 1 } };
  const first = writeEvidence(own, "synthetic", input);
  const second = writeEvidence(own, "synthetic", input);
  assert.notEqual(first, second);
  const publicCopy = JSON.parse(readFileSync(first, "utf8"));
  assert.equal(publicCopy.env.evidenceDir, "<phase2-evidence>");
  assert.equal(publicCopy.raw.childSummary.entryUrl, "file://<local-path>");
  assert.deepEqual(publicCopy.assertions, input.assertions);
  assert.deepEqual(publicCopy.summary, input.summary);
  assert.equal(readFileSync(first, "utf8").includes(path), false);
  const target = join(own, "outside-marker.txt");
  writeFileSync(target, "not to be modified");
  const root = jar.create("symlink-cleanup");
  symlinkSync(target, join(root.path, "external-file-link"));
  jar.deleteAll();
  assert.equal(existsSync(target), true);
  assert.equal(readFileSync(target, "utf8"), "not to be modified");
  await record("privacy-regression-01.json", { experiment: "phase2-recorder-publication-regression", result: "PASS",
    syntheticOnly: true, checks: ["metadata-redacted", "raw-file-url-redacted", "failed-status-preserved",
      "exclusive-next-output", "symlink-target-preserved"],
    source: await sources(["experiments/phase2/audit/privacy-regression.ts", "experiments/phase2/core/lib/harness.ts"]),
    noScoredCoreTrialRepeated: true });
} finally { jar.deleteAll(); await removeOwned(own); }
