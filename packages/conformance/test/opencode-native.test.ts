import { createHash } from "node:crypto";
import { readFile, rm } from "node:fs/promises";
import { createOpenCodeAdapter } from "@self/module-opencode-adapter";
import { expect, it } from "vitest";
import { DECISION_MATRIX } from "./fixtures/cross-harness-matrix.js";
import { createTestKernel } from "./helpers.js";

interface NativeCase {
  id: string;
  command: string;
  expectedDenied: boolean;
  effect: "allow" | "ask" | "deny";
  message?: string;
  executed: boolean;
}
interface NativeRecord {
  schemaVersion: string;
  host: string;
  engine: { sdk: string; sdkVersion: string; plugin: string; pluginVersion: string };
  environment: { node: string; platform: string; arch: string };
  gate: { rule: string; denyMessage: string };
  cases: NativeCase[];
  executed: string[];
  summaryDigest: string;
}

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value as Record<string, unknown>)
        .sort()
        .map((k) => [k, canonical((value as Record<string, unknown>)[k])]),
    );
  }
  return value;
}

/**
 * C09-23 replays the original native assertion record. In its historical
 * schema, `executed` means `permission.assert` returned successfully. Only
 * the kernel side exercised an executor in this comparison.
 */
it("C09-23 the OpenCode adapter matches the recorded native permission assertions", async () => {
  const url = new URL("./fixtures/opencode-native-record.json", import.meta.url);
  const record = JSON.parse(await readFile(url, "utf8")) as NativeRecord;

  // Checksum of the decision-bearing data, independent of the metadata.
  const recomputed =
    "sha256:" +
    createHash("sha256")
      .update(JSON.stringify(canonical({ cases: record.cases, executed: record.executed })))
      .digest("hex");
  expect(recomputed).toBe(record.summaryDigest);

  expect(record.host).toBe("opencode");
  expect(record.engine).toEqual({
    sdk: "@opencode/sdk", sdkVersion: "2.4.3", plugin: "@opencode/plugin", pluginVersion: "2.4.3",
  });
  expect(record.environment).toEqual({ node: "v26.10.0", platform: "darwin", arch: "arm64" });

  // The record agrees with the shared matrix and is not degenerate.
  expect(record.cases.map(({ id, command, expectedDenied }) => ({ id, command, denied: expectedDenied })))
    .toEqual(DECISION_MATRIX);
  for (const c of record.cases) {
    expect(c.effect).toBe(c.expectedDenied ? "deny" : "allow");
    expect(c.executed).toBe(!c.expectedDenied);
    if (c.effect === "deny") expect(c.message).toBe(record.gate.denyMessage);
  }
  expect(record.cases.some((c) => c.expectedDenied)).toBe(true);
  expect(record.cases.some((c) => !c.expectedDenied)).toBe(true);

  const kernelExecuted: string[] = [];
  const adapter = createOpenCodeAdapter();
  const { kernel, runId, dir } = await createTestKernel({
    modules: [adapter],
    toolExecutor: async (action) => {
      kernelExecuted.push(String(action.payload.command));
      return { actionId: action.actionId, status: "succeeded" };
    },
  });
  try {
    for (const c of record.cases) {
      const outcome = await kernel.executeTool({
        runId,
        action: { actionId: c.id, kind: "shell", payload: { command: c.command } },
      });
      expect(outcome.status, c.id).toBe(c.effect === "deny" ? "denied" : "succeeded");
      if (c.effect === "deny") expect(outcome.detail).toBe(record.gate.denyMessage);
    }
    expect(kernelExecuted).toEqual(record.executed);
  } finally {
    await kernel.close();
    await rm(dir, { recursive: true, force: true });
  }
});
