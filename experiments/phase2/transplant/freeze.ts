import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { baselineDigest, hash, record } from "../common.ts";
const bytes = await readFile(new URL("./manifest.json", import.meta.url));
await record("transplant-manifest-01.json", {classification:"pre-run-frozen-manifest", frozenAt:new Date().toISOString(), baselineDigest, manifestSha256:hash(bytes), manifest:JSON.parse(bytes.toString()), command:"TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/freeze.ts"});
