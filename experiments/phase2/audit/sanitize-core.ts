/** Retain private originals and generate publication copies without changing outcomes. */
import assert from "node:assert/strict";
import { chmod, copyFile, mkdir, readFile, readdir, rename, unlink, writeFile } from "node:fs/promises";
import { constants } from "node:fs";
import { join, resolve } from "node:path";
import { fresh, evidenceRoot, root, hash, record, sources } from "../common.ts";

const archive = await fresh("private-core-raw");
await chmod(archive, 0o700);
const maps = [[root, "<phase2-checkout>"], [resolve(root, "../self-kernel"), "<baseline>"]]
  .sort((a, b) => b[0]!.length - a[0]!.length);
const scientific = (r: any) => JSON.stringify({ schema: r.schema, runId: r.runId, generatedAt: r.generatedAt,
  baseline: r.baseline, scope: r.scope, limits: r.limits, observations: r.observations, assertions: r.assertions, summary: r.summary });
const transformations: any[] = [];
for (const name of (await readdir(evidenceRoot)).filter(n => /^core-0[1-5]-.*\.run\d+\.json$/u.test(n)).sort()) {
  const path = join(evidenceRoot, name);
  const raw = await readFile(path);
  const original = JSON.parse(raw.toString("utf8"));
  const text = JSON.stringify(original, (key, value: any) => {
    if (key === "evidenceDir") return "<phase2-evidence>";
    if (typeof value !== "string") return value;
    for (const [prefix, label] of maps) value = value.replaceAll(prefix, label);
    return value.replace(/\/(?:Users|home)\/[^\s"']+/gu, "<local-path>")
      .replace(/\/(?:private\/)?var\/folders\/[^\s"']+/gu, "<temporary-path>");
  }, 2) + "\n";
  const sanitized = JSON.parse(text);
  assert.equal(scientific(sanitized), scientific(original), "sanitization must not alter scientific values/statuses");
  const destination = join(archive, name);
  await copyFile(path, destination, constants.COPYFILE_EXCL);
  await chmod(destination, 0o600);
  assert.equal(hash(await readFile(destination)), hash(raw));
  // Remove only this original file after verified private retention, then create
  // the sanitized publication copy exclusively. No scored result is rerun.
  await unlink(path);
  await writeFile(path, text, { flag: "wx", mode: 0o600 });
  transformations.push({ file: name, privateOriginalSha256: hash(raw), publicationSha256: hash(text),
    scientificValuesUnchanged: true, originalSummary: original.summary,
    transformation: "env.evidenceDir replaced; personal absolute strings/file URLs relocated in metadata/raw only" });
}
assert.equal(transformations.length, 9);
await record("core-sanitization-01.json", { classification: "publication-redaction-transformation-not-a-new-trial",
  recordedAt: new Date().toISOString(), privateOriginalArchive: "<operator-private-directory>",
  privateOriginalsRetained: true, transformations,
  source: await sources(["experiments/phase2/audit/sanitize-core.ts", "experiments/phase2/common.ts"]),
  sourceBeforeRecorderFixCommit: "f4af536", scope: "No assertion, observation, status, count or behavioral outcome changed" });
