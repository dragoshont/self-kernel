import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";

export const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
export const baselineDigest = "8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374";
export const evidenceRoot = join(root, "evidence/phase2/2026-12-03");
export const hash = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
export const jsonHash = (value: unknown) => hash(JSON.stringify(value));
export const dep = (path: string) => join(root, "node_modules/@earendil-works/pi-coding-agent", path);
export const sdkDep = (path: string) => join(root, "scripts/opencode-native-deps/node_modules", path);

export async function fresh(label: string) {
  const parent = join(tmpdir(), "opencode");
  await mkdir(parent, { recursive: true });
  return mkdtemp(join(parent, `phase2-${label}-`));
}

export async function isolate(directory: string) {
  for (const key of Object.keys(process.env)) {
    if (/TOKEN|SECRET|PASSWORD|API_KEY|OPENCODE|ANTHROPIC|OPENAI|COPILOT/iu.test(key)) delete process.env[key];
  }
  for (const [key, name] of [["HOME", "home"], ["XDG_CONFIG_HOME", "config"], ["XDG_DATA_HOME", "data"],
    ["XDG_CACHE_HOME", "cache"], ["XDG_STATE_HOME", "state"]]) {
    process.env[key!] = join(directory, name!);
    await mkdir(process.env[key!]!, { recursive: true, mode: 0o700 });
  }
  process.env["SELF_FIXTURE_PROVIDER_CREDENTIAL"] = "phase2-public-fixture-not-a-secret";
  process.env["OPENCODE_DISABLE_AUTOUPDATE"] = "1";
}

export async function sources(paths: readonly string[]) {
  return Object.fromEntries(await Promise.all(paths.map(async (path) => [path, hash(await readFile(join(root, path)))])));
}

export async function record(name: string, value: unknown) {
  await mkdir(evidenceRoot, { recursive: true });
  const path = join(evidenceRoot, name);
  const text = JSON.stringify(value, (_key, value: unknown) => {
    if (typeof value !== "string") return value;
    return value.replaceAll(root, "<phase2-checkout>")
      .replace(/\/(?:Users|home)\/[^\s"']+/gu, "<local-path>")
      .replace(/\/(?:private\/)?var\/folders\/[^\s"']+/gu, "<temporary-path>");
  }, 2) + "\n";
  await writeFile(path, text, { flag: "wx", mode: 0o600 });
  console.log(JSON.stringify({ recorded: relative(root, path), sha256: hash(text) }));
}

export async function removeOwned(directory: string) {
  if (!directory.startsWith(join(tmpdir(), "opencode", "phase2-"))) throw new Error("refuse unowned cleanup");
  await rm(directory, { recursive: true, force: true });
}

export async function treeSources(directory: string): Promise<Record<string, string>> {
  const result: Record<string, string> = {};
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "evidence") continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) Object.assign(result, await treeSources(path));
    else if (entry.isFile()) result[relative(root, path).replaceAll("\\", "/")] = hash(await readFile(path));
  }
  return result;
}
