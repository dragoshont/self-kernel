/** Final local artifact inventory. No model, host, network, install or push. */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { access, readFile, readdir, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { sourceDigest } from "../../scripts/source-digest.ts";
import { root, evidenceRoot, baselineDigest, hash, record, treeSources } from "./common.ts";
import { coreTreeDigest } from "./core/lib/digest.ts";
import { firstPartyRuntimeFingerprint } from "./applications/runtime-provenance.ts";

const exec = promisify(execFile);
await access(join(evidenceRoot, "publication-validation-01.json"));
const validated = JSON.parse(await readFile(join(evidenceRoot, "publication-validation-01.json"), "utf8"));
assert.equal(validated.result, "PASS");
assert.equal(await sourceDigest(root), baselineDigest);
const records: Record<string, unknown> = {};
let totalBytes = 0;
for (const name of (await readdir(evidenceRoot)).filter(n => n.endsWith(".json") && !n.startsWith("artifact-manifest-")).sort()) {
  const bytes = await readFile(join(evidenceRoot, name));
  const value = JSON.parse(bytes.toString("utf8"));
  totalBytes += bytes.length;
  records[name] = { sha256: hash(bytes), bytes: bytes.length,
    classification: value.classification ?? value.schema ?? value.experiment ?? "record",
    status: typeof value.result === "string" ? value.result : typeof value.result?.status === "string" ? value.result.status
      : value.summary?.overall ?? value.H1?.status ?? "RECORDED" };
}
const source = await treeSources(join(root, "experiments/phase2"));
const sourceDigestValue = await coreTreeDigest(join(root, "experiments/phase2"));
const experimentalCodeRevision = (await exec("git", ["rev-parse", "HEAD"], { cwd: root })).stdout.trim();
const sourceStatus = (await exec("git", ["status", "--porcelain", "--", "experiments/phase2"], { cwd: root })).stdout.trim();
assert.equal(sourceStatus, "", "commit final experiment source before generating the manifest");
const protocolPath = resolve(root, "../self-kernel-research-phase2/PHASE2_EXPERIMENT_PROTOCOL.md");
const protocolBirth = (await stat(protocolPath)).birthtime.toISOString();
const dependencies: Record<string, string> = {};
for (const path of ["package-lock.json", "scripts/opencode-native-deps/package-lock.json",
  "node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/compaction.js",
  "node_modules/@earendil-works/pi-coding-agent/dist/core/compaction/utils.js",
  "node_modules/@earendil-works/pi-agent-core/dist/agent-loop.js"]) dependencies[path] = hash(await readFile(join(root, path)));
await record("artifact-manifest-01.json", { classification: "final-local-source-and-evidence-inventory", result: "PASS",
  createdAt: new Date().toISOString(), experimentalCodeRevision,
  baseline: { implementationPublication: "4f2e40aebf4d5b7a3b1d32da96f8c662acef49b6",
    researchPublication: "2e10a5c27abe2810a86dded928bc15c757b9b7bf", canonicalSourceDigest: baselineDigest },
  finalExperimentSourceDigest: sourceDigestValue,
  digestMethod: "SHA256: each experiment-tree-relative POSIX path UTF8 byte length as 8-byte big-endian, path, NUL, raw bytes; entries UTF8 byte sorted. All experimental source/docs/staged versions included; evidence is separate.",
  finalExperimentSource: source, dependencyInputs: dependencies, currentFirstPartyRuntime: await firstPartyRuntimeFingerprint(),
  records, recordCount: Object.keys(records).length, recordBytes: totalBytes,
  validationRecord: "publication-validation-01.json", scientificOutcomes: { H1: "PARTIAL", H2: "FAIL", H3: "PARTIAL", H4: "PARTIAL", H5: "PARTIAL" },
  accounting: { protocolFileCreatedAt: protocolBirth, finalizedAt: new Date().toISOString(),
    interpretation: "file creation-to-finalization wall interval, not active developer time or a causal arm comparison",
    actualApplicationLocalRequests: 3, applicationInputTokens: 788, applicationOutputTokens: 78,
    scoredCompactionInference: "scripted only", coordinatorWorkerReviewUsage: "not exposed; not zero",
    githubCopilotAuthorization: "existing subscription/credits explicitly clarified by operator", separateProviderPurchase: false,
    publicPush: false, remoteHostAccess: false },
  exclusions: ["this manifest's own bytes (self-reference)", "private raw core originals (retained separately; public lineage ledger included)",
    "operator credentials/private artifacts", "claims that every hypothesis or semantic assertion passed"] });
