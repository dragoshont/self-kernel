#!/usr/bin/env node

/**
 * Records the OpenCode native differential for C09-23.
 *
 * This script drives a REAL in-process OpenCode host (OpenCode.create from
 * @opencode/sdk) with a `permission.evaluate` plugin gate that denies `rm -rf`,
 * submits every command in the shared decision matrix through the host's own
 * `ctx.permission.assert`, and writes the resulting native effects to a JSON
 * fixture. No self-kernel code participates in the recorded decisions — this is
 * foreign-host ground truth, in the same role the pinned Pi artifact plays for
 * C09-02.
 *
 * The OpenCode SDK (~400 MB, with a native `@parcel/watcher` install script) is
 * deliberately NOT a repository dependency: adding it would put a from-source
 * native build and a large optional-binary graph into the deterministic `npm
 * ci` / zero-skip CI graph. So this recorder is run out-of-band, on a machine
 * where the OpenCode SDK is installed, exactly as the physical and container
 * evidence is captured outside CI:
 *
 *   npm i @opencode/sdk@2.4.3 @opencode/plugin@2.4.3
 *   npx tsx scripts/record-opencode-native.ts \
 *     packages/conformance/test/fixtures/opencode-native-record.json
 *
 * The committed fixture's `engine` and `environment` blocks record exactly
 * which engine and host produced it.
 */

import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { DECISION_MATRIX } from "../packages/conformance/test/fixtures/cross-harness-matrix.js";

const GATE_RULE = "(^|\\s)rm\\s+-rf(\\s|$)";

type Json = Record<string, unknown>;

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value as Json)
        .sort()
        .map((key) => [key, canonical((value as Json)[key])]),
    );
  }
  return value;
}

async function main(): Promise<void> {
  const outPath = resolve(
    process.argv[2] ?? "packages/conformance/test/fixtures/opencode-native-record.json",
  );

  const { OpenCode } = (await import("@opencode/sdk")) as {
    OpenCode: { create: (o: unknown) => Promise<{ model: { list: () => Promise<unknown> }; close?: () => Promise<void> }> };
  };
  const { Plugin } = (await import("@opencode/plugin")) as {
    Plugin: { define: (p: unknown) => unknown };
  };

  const cases: Json[] = [];
  const executed: string[] = [];

  const gate = Plugin.define({
    id: "self.permission-gate",
    async setup(ctx: {
      permission: {
        hook: (name: string, handler: (event: {
          action: string;
          resources: readonly string[];
          effect: string;
          message?: string;
        }) => void) => Promise<void> | void;
        assert: (input: { sessionID: string; action: string; resources: string[] }) => Promise<void>;
      };
      session: { create: (input: { title: string }) => Promise<{ id: string }> };
    }) {
      await ctx.permission.hook("evaluate", (event) => {
        if (
          event.action === "bash" &&
          event.resources.some((resource) => new RegExp(GATE_RULE).test(resource))
        ) {
          event.effect = "deny";
          event.message = "Dangerous command blocked";
        }
      });
      const session = await ctx.session.create({ title: "conformance" });
      for (const scenario of DECISION_MATRIX) {
        let effect = "allow";
        let message: string | undefined;
        try {
          await ctx.permission.assert({
            sessionID: session.id,
            action: "bash",
            resources: [scenario.command],
          });
        } catch (error) {
          effect = "deny";
          message = String((error as Error)?.message ?? error);
        }
        const wasExecuted = effect !== "deny";
        if (wasExecuted) executed.push(scenario.command);
        const entry: Json = {
          id: scenario.id,
          command: scenario.command,
          expectedDenied: scenario.denied,
          effect,
          executed: wasExecuted,
        };
        if (message !== undefined) entry.message = message;
        cases.push(entry);
      }
    },
  });

  const instance = await OpenCode.create({ plugins: [gate] });
  await instance.model.list(); // triggers location-scoped plugin activation
  await new Promise((r) => setTimeout(r, 5000));
  await instance.close?.();

  const sdkVersion = await readVersion("@opencode/sdk");
  const pluginVersion = await readVersion("@opencode/plugin");

  const record: Json = {
    schemaVersion: "0.1",
    host: "opencode",
    engine: {
      sdk: "@opencode/sdk",
      sdkVersion,
      plugin: "@opencode/plugin",
      pluginVersion,
    },
    environment: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
    },
    method:
      "Real in-process OpenCode host (OpenCode.create) with a permission.evaluate plugin gate that denies `rm -rf`. Each matrix command was submitted through the host's own ctx.permission.assert(); `executed` lists the commands the real permission engine permitted to run. No kernel or adapter was involved in producing this record.",
    gate: { rule: `/${GATE_RULE}/ on action === "bash"`, denyMessage: "Dangerous command blocked" },
    cases,
    executed,
  };
  record.summaryDigest =
    "sha256:" +
    createHash("sha256").update(JSON.stringify(canonical({ cases, executed }))).digest("hex");

  await writeFile(outPath, JSON.stringify(record, null, 2) + "\n", "utf8");
  process.stderr.write(`recorded ${cases.length} cases -> ${outPath}\n`);
}

async function readVersion(spec: string): Promise<string> {
  try {
    const mod = (await import(`${spec}/package.json`, { with: { type: "json" } })) as {
      default?: { version?: string };
    };
    return mod.default?.version ?? "unknown";
  } catch {
    return "unknown";
  }
}

main().catch((error) => {
  process.stderr.write(`${String((error as Error)?.stack ?? error)}\n`);
  process.exitCode = 1;
});
