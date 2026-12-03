// ESM resolve hook that records every module the child resolves while importing
// the bare `@self/kernel` specifier. Purely observational: it logs specifier and
// resolved URL, then defers to the default resolver. Writes one JSON object per
// line to process.env.PROBE_LOG. It never rewrites a resolution.

import { appendFileSync } from "node:fs";

const LOG = process.env.PROBE_LOG;

function log(record) {
  if (!LOG) return;
  try {
    appendFileSync(LOG, JSON.stringify(record) + "\n");
  } catch {
    /* observation must never break resolution */
  }
}

export async function resolve(specifier, context, nextResolve) {
  const result = await nextResolve(specifier, context);
  log({
    specifier,
    url: result && result.url ? result.url : null,
    format: result && result.format ? result.format : null,
    builtin: specifier.startsWith("node:"),
  });
  return result;
}
