import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { rm } from "node:fs/promises";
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
 * C09-23 — A genuine OpenCode native differential.
 *
 * `opencode-native-record.json` was produced by a real in-process OpenCode
 * host (engine recorded in the file), NOT by this kernel. This test first
 * checks the record is internally consistent and honestly labelled as a
 * foreign host, then proves the bounded adapter reproduces the real engine's
 * decisions and protected-effect set for the same matrix. The OpenCode SDK is
 * not a CI dependency, so this record stands as the recorded native
 * differential — the same role the pinned Pi artifact plays, but captured for
 * OpenCode out-of-band.
 */
it("C09-23 the OpenCode adapter reproduces the recorded real-engine decisions and effects", async () => {
  const url = new URL("./fixtures/opencode-native-record.json", import.meta.url);
  const record = JSON.parse(await readFile(url, "utf8")) as NativeRecord;

  // Tamper seal over the decision-bearing part of the record.
  const recomputed =
    "sha256:" +
    createHash("sha256")
      .update(JSON.stringify(canonical({ cases: record.cases, executed: record.executed })))
      .digest("hex");
  expect(recomputed).toBe(record.summaryDigest);

  // Honest foreign-host labelling: a real OpenCode engine, a real environment,
  // and an SDK version distinct from this repository's own contracts.
  expect(record.host).toBe("opencode");
  expect(record.engine.sdk).toBe("@opencode/sdk");
  expect(record.engine.sdkVersion).toMatch(/^\d+\.\d+\.\d+$/);
  expect(record.environment.platform).toBeTruthy();
  expect(record.environment.arch).toBeTruthy();

  // The record agrees with the shared matrix and is not degenerate.
  expect(record.cases.map((c) => c.id)).toEqual(DECISION_MATRIX.map((c) => c.id));
  for (const c of record.cases) {
    expect(c.effect === "deny").toBe(c.expectedDenied);
    expect(c.executed).toBe(!c.expectedDenied);
    if (c.effect === "deny") expect(c.message).toBe(record.gate.denyMessage);
  }
  expect(record.cases.some((c) => c.expectedDenied)).toBe(true);
  expect(record.cases.some((c) => !c.expectedDenied)).toBe(true);

  // The differential: same matrix through the kernel + adapter must reach the
  // identical decisions and the identical set of executed protected effects.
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
    const adapterDecisions: Record<string, "allow" | "deny"> = {};
    for (const c of record.cases) {
      const outcome = await kernel.executeTool({
        runId,
        action: { actionId: c.id, kind: "shell", payload: { command: c.command } },
      });
      const decision = outcome.status === "denied" ? "deny" : "allow";
      adapterDecisions[c.id] = decision;
      expect(decision, c.id).toBe(c.effect === "deny" ? "deny" : "allow");
      if (c.effect === "deny") expect(outcome.detail).toBe(record.gate.denyMessage);
    }
    expect(kernelExecuted).toEqual(record.executed);
  } finally {
    await kernel.close();
    await rm(dir, { recursive: true, force: true });
  }
});
