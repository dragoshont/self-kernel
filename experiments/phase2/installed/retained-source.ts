/** Reconstruct retained attempt 01 exactly without executing or overwriting it. */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
export async function retainedInstalledAttempt02() {
  let source = await readFile(new URL("./run.ts", import.meta.url), "utf8");
  source = source.replace('"user.email=" + ["fixture", "example.invalid"].join("@")',
    JSON.stringify("user.email=" + ["fixture", "example.invalid"].join("@")));
  assert.equal(sha(source), "c5a146d99e6204085918223bbe3be512c8f99d2978b5942090e629287e7ff1a3");
  return source;
}
export async function retainedInstalledAttempt01() {
  let source = await retainedInstalledAttempt02();
  source = source.replace('join(pluginDir, "index.js")', 'join(pluginDir, "index.ts")');
  source = source.replace('    main: "index.js", exports: "./index.js" }));',
    '    exports: { ".": "./index.ts" }, opencode: { server: "./index.ts" } }));');
  source = source.replace('["add", "package.json", "index.js"]', '["add", "package.json", "index.ts"]');
  source = source.replace('    if (!text) return null;\n', '');
  source = source.replace('  await api("agent.list", undefined, { "location[directory]": workspace });\n' +
    '  let inventory: any = [];\n' +
    '  for (let i = 0; i < 30; i++) {\n' +
    '    inventory = await api("plugin.list", undefined, { "location[directory]": workspace });\n' +
    '    if (JSON.stringify(inventory).includes("phase2.installed-pi-summary") && JSON.stringify(inventory).includes("active")) break;\n' +
    '    await new Promise(resolve => setTimeout(resolve, 200));\n' +
    '  }', '  const inventory = await api("plugin.list", undefined, { "location[directory]": workspace });');
  assert.equal(sha(source), "cf8d10b4fa17ac02f6b01ab436742cd4cb355508dcc56208954bcc0e79c4544b");
  return source;
}
if (process.argv.includes("--emit")) process.stdout.write(await retainedInstalledAttempt01());
