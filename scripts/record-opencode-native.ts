#!/usr/bin/env node

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ChildProcessTransport as PolicyTransport } from "@self/kernel";
import type { BridgeDecision } from "@self/module-opencode-adapter/native-bridge";
import { DECISION_MATRIX } from "../packages/conformance/test/fixtures/cross-harness-matrix.js";
import { sourceDigest } from "./source-digest.js";

const denyMessage = "Dangerous command blocked";
const unavailableMessage = "Kernel authorization unavailable";
const worker = { kernelId: "native-policy", identity: "native-tool-fixture", roles: ["worker"] };
const timeoutMs = 1_000;
const dependencyRoot = new URL("./opencode-native-deps/", import.meta.url);
const extensionId = "org.self.opencode-bounded-adapter";
const workerEntry = fileURLToPath(new URL("./opencode-native-worker.ts", import.meta.url));
const root = fileURLToPath(new URL("../", import.meta.url));
const output = resolve(process.argv[2] ?? join(root, "evidence/opencode-native/latest.json"));
const digest = await sourceDigest();
const build = spawnSync(process.execPath, [join(root, "node_modules/typescript/bin/tsc"), "-b", "--force"], {
  cwd: root,
  stdio: "inherit",
});
if (build.status !== 0) throw build.error ?? new Error("fresh recorder build failed");
const { ChildProcessTransport, parsePolicyDecision } = await import("@self/kernel");
const { createNativePermissionBridge } = await import("@self/module-opencode-adapter/native-bridge");
const workspace = await mkdtemp(join(tmpdir(), "self-opencode-native-"));

try {
  // The embedded host reads environment at import and does not need the
  // operator's real OpenCode config, sessions, or credentials.
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("OPENCODE_")) delete process.env[key];
  }
  process.env.HOME = workspace;
  process.env.XDG_CONFIG_HOME = join(workspace, "config");
  process.env.XDG_DATA_HOME = join(workspace, "data");
  process.env.XDG_CACHE_HOME = join(workspace, "cache");
  process.env.XDG_STATE_HOME = join(workspace, "state");
  process.env.SELF_FIXTURE_PROVIDER_CREDENTIAL = "fixture";
  process.chdir(workspace);

  const engine = await verifyDependencyClosure();
  const { fixtureAction, runNativeToolCases, runNativeSameProviderControl } = await import("./opencode-native-deps/host.js");
  const scenarios = DECISION_MATRIX.map(({ id, command, denied }) => ({
    id, resource: command, denied, ...(denied ? { message: denyMessage } : {}),
  }));

  const native = await runNativeToolCases(workspace, scenarios);
  const healthy = await openPolicyProcess("healthy");
  const healthyDecisions: BridgeDecision[] = [];
  const healthyBridge = makeBridge(healthy.transport, healthyDecisions);
  let bridged;
  try {
    bridged = await runNativeToolCases(workspace, [
      ...scenarios,
      {
        id: "configured_deny", resource: "echo fixture", denied: true, configuredDeny: true,
        message: `Permission denied: ${fixtureAction}`,
      },
    ], healthyBridge);
    const expected = scenarios.map(({ id, denied }) => ({
      actionId: `call_${id}`,
      result: denied ? "deny" : "allow",
    }));
    assert.deepEqual(healthyDecisions, expected);
    assert.deepEqual(healthy.kernelDecisions, expected);
    assert.deepEqual(bridged.slice(0, scenarios.length), native);
  } finally {
    await healthy.transport.shutdown();
  }
  const faultResults = [];
  for (const [fault, expected] of [
    ["exit", "unavailable"], ["timeout", "timeout"], ["malformed", "invalid"],
  ] as const) {
    const service = await openPolicyProcess(fault);
    try {
      const result = await runFault(expected, service.transport);
      assert.equal(service.exitedDuringRequest(), fault === "exit");
      faultResults.push({ ...result, workerExited: service.exitedDuringRequest() });
      assert.deepEqual(service.kernelDecisions, [], `${fault}: no completed kernel evaluation expected`);
    } finally {
      await service.transport.shutdown();
    }
  }

  const sameProviderRouting = await runNativeSameProviderControl(workspace);
  assert.equal(await sourceDigest(), digest, "source changed during the native recording");
  const record = {
    schemaVersion: "0.2",
    recordedAt: new Date().toISOString(),
    source: { digest },
    engine,
    environment: { node: process.version, platform: process.platform, arch: process.arch },
    transport: { host: "in-process OpenCode SDK", provider: "scripted response via injected fetch", kernel: "child-process NDJSON-RPC over stdio" },
    effect: "In-memory marker inside a native custom tool, after OpenCode permission authorization. Resource strings are never executed.",
    cases: scenarios,
    native,
    bridge: { nativeToolResults: bridged, hostDecisions: healthyDecisions, kernelDecisions: healthy.kernelDecisions },
    faults: faultResults,
    sameProviderRouting,
  };
  await mkdir(dirname(output), { recursive: true });
  await writeFile(output, `${JSON.stringify(record, null, 2)}\n`);
  console.log(`Recorded ${native.length} native comparison cases, ${bridged.length} bridged cases, and ${faultResults.length} faults.`);

  function makeBridge(transport: PolicyTransport, observations: BridgeDecision[]) {
    return createNativePermissionBridge({
      transport, action: fixtureAction, runId: "native-fixture", worker, timeoutMs,
      onDecision: (decision) => observations.push(decision),
    });
  }

  async function runFault(expected: "timeout" | "unavailable" | "invalid", transport: PolicyTransport) {
    const observations: BridgeDecision[] = [];
    const [outcome] = await runNativeToolCases(workspace, [
      { id: expected, resource: "echo fixture", denied: true, message: unavailableMessage },
    ], makeBridge(transport, observations));
    assert.deepEqual(observations, [{ actionId: `call_${expected}`, result: expected }]);
    return { fault: expected, outcome, hostDecisions: observations };
  }
} finally {
  process.chdir(root);
  await rm(workspace, { recursive: true, force: true });
}

async function verifyDependencyClosure() {
  const rawLock = await readFile(new URL("package-lock.json", dependencyRoot));
  const lock = JSON.parse(rawLock.toString("utf8")) as {
    packages: Record<string, { version: string; optional?: boolean }>;
  };
  const dependencies = Object.entries(lock.packages).filter(([path]) => path.startsWith("node_modules/"));
  for (const [path, pkg] of dependencies) {
    try {
      const installed = JSON.parse(await readFile(new URL(`${path}/package.json`, dependencyRoot), "utf8"));
      assert.equal(installed.version, pkg.version, `installed version differs from lockfile: ${path}`);
    } catch (error) {
      if (!(pkg.optional && (error as NodeJS.ErrnoException).code === "ENOENT")) throw error;
    }
  }
  return {
    sdkVersion: lock.packages["node_modules/@opencode/sdk"]!.version,
    pluginVersion: lock.packages["node_modules/@opencode/plugin"]!.version,
    dependencyLockDigest: createHash("sha256").update(rawLock).digest("hex"),
  };
}

async function openPolicyProcess(fault: "healthy" | "malformed" | "timeout" | "exit") {
  const kernelDecisions: BridgeDecision[] = [];
  let exitedDuringRequest = false;
  const transport = new ChildProcessTransport({
    command: [process.execPath, "--import", import.meta.resolve("tsx"), workerEntry, join(workspace, `kernel-${fault}`), fault],
    extensionId,
    maxRequestBytes: 64 * 1024,
    maxResponseBytes: 64 * 1024,
    onCrash(error) {
      exitedDuringRequest = error.message.startsWith("extension process exited (code=23,");
    },
    onEvent(type, data) {
      if (type !== "native.policy.evaluated") return;
      const decision = parsePolicyDecision(data.decision);
      if (typeof data.actionId === "string" && (decision?.kind === "allow" || decision?.kind === "deny")) {
        kernelDecisions.push({ actionId: data.actionId, result: decision.kind });
      }
    },
  });
  try {
    await transport.start({ extensionId, kernel: { kernelId: worker.kernelId }, grants: [] });
    return { transport, kernelDecisions, exitedDuringRequest: () => exitedDuringRequest };
  } catch (error) {
    await transport.shutdown();
    throw error;
  }
}
