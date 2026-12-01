import { createConnection } from "node:net";
import { chmod, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  A4_AGENT_ID,
  A4PromotionController,
  startA4Gateway,
} from "../../../scripts/experiment-a4-kernel.js";
import {
  A4_HOST_PIN,
  A4_MODEL,
  A4_PERMISSION_ACTION,
  A4_PERMISSION_RESOURCE,
  A4_PLUGIN_API_PIN,
  A4_PLUGIN_ID,
  A4_PROTOCOL,
  A4_REQUEST_SCHEMA,
  A4_TOOL_NAME,
  a4HostConfig,
  a4PluginSource,
  a4ToolObservations,
  exactModelRef,
  hasExactA4Permissions,
  inspectA4LocationConfig,
  inspectA4PluginInventory,
  inspectA4RouteInventory,
  parsePromotionReply,
  parsePromotionRequest,
  sha256Hex,
  type A4PromotionRequest,
} from "../../../scripts/experiment-a4-protocol.js";

const cleanup: string[] = [];

afterEach(async () => {
  for (const directory of cleanup.splice(0)) {
    await makeWritable(directory).catch(() => undefined);
    await rm(directory, { recursive: true, force: true });
  }
});

async function makeWritable(directory: string): Promise<void> {
  await chmod(directory, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) await makeWritable(join(directory, entry.name));
  }
}

async function request(socketPath: string, value: unknown): Promise<unknown> {
  return await rawRequest(socketPath, `${JSON.stringify(value)}\n`);
}

async function rawRequest(socketPath: string, line: string): Promise<unknown> {
  return await new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    let text = "";
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("A4 test gateway timeout"));
    }, 3_000);
    socket.setEncoding("utf8");
    socket.on("connect", () => socket.write(line));
    socket.on("data", (chunk: string) => {
      text += chunk;
      const boundary = text.indexOf("\n");
      if (boundary < 0) return;
      clearTimeout(timer);
      try {
        resolve(JSON.parse(text.slice(0, boundary)));
      } catch (error) {
        reject(error);
      } finally {
        socket.destroy();
      }
    });
    socket.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function promotionRequest(overrides: Partial<A4PromotionRequest> = {}): A4PromotionRequest {
  return {
    schemaVersion: A4_REQUEST_SCHEMA,
    requestID: "call_a4_1",
    sessionID: "session_a4_1",
    messageID: "message_a4_1",
    agent: A4_AGENT_ID,
    protocol: A4_PROTOCOL,
    input: { operation: "promote" },
    ...overrides,
  };
}

describe("experiment A4 protocol pin", () => {
  it("pins the actual 2.0.31 API family and one host operation", () => {
    expect(A4_HOST_PIN).toEqual({
      cliVersion: "2.0.31",
      openapi: "3.1.0",
      openapiDigest: "49783d286c057b69d5ec41cbecab4531496c609045e48a1dad3ef3653aa871ce",
    });
    expect(A4_MODEL).toEqual({
      providerID: "github-copilot",
      id: "mai-code-2",
      variant: "max",
    });
    expect(A4_PLUGIN_API_PIN).toMatchObject({
      hostVersion: "2.0.31",
      externalPluginPackageImported: false,
      methods: expect.arrayContaining([
        "ctx.tool.transform(editor.add)",
        "ctx.permission.assert",
      ]),
    });
    expect(parsePromotionRequest(promotionRequest())).toEqual(promotionRequest());
    expect(() => parsePromotionRequest({ ...promotionRequest(), path: "forbidden" })).toThrowError(
      expect.objectContaining({ code: "E_A4_PROTOCOL" }),
    );
    expect(() => parsePromotionRequest({
      ...promotionRequest(),
      input: { operation: "edit" },
    })).toThrowError(expect.objectContaining({ code: "E_A4_INPUT" }));
  });

  it("uses the actual V2 location config keys and contains no provider secret field", () => {
    const spec = "git+file:///tmp/a4-plugin";
    const config = a4HostConfig(spec);
    expect(config).toEqual({
      $schema: "https://opencode.ai/config.json",
      update: "disable",
      share: "disabled",
      plugins: [spec],
      permissions: [
        { action: "*", resource: "*", effect: "deny" },
        { action: A4_PERMISSION_ACTION, resource: A4_PERMISSION_RESOURCE, effect: "allow" },
      ],
    });
    expect(config).not.toHaveProperty("plugin");
    expect(config).not.toHaveProperty("permission");
    expect(JSON.stringify(config)).not.toMatch(/credential|token|secret|provider/iu);
  });

  it("verifies the disposable config source and rejects inherited plugins", () => {
    const spec = "git+file:///tmp/a4-plugin";
    const configPath = "/private/tmp/a4/opencode.jsonc";
    const local = {
      type: "document",
      path: configPath,
      info: a4HostConfig(spec),
    };
    const exact = inspectA4LocationConfig([local], configPath, spec);
    expect(exact).toMatchObject({
      localDocumentFound: true,
      localPluginExact: true,
      localPermissionsExact: true,
      inheritedPluginCount: 0,
      exact: true,
      blockers: [],
    });
    const inherited = inspectA4LocationConfig([
      { type: "document", path: "/operator/config/opencode.jsonc", info: { plugins: ["other"] } },
      local,
    ], configPath, spec);
    expect(inherited.exact).toBe(false);
    expect(inherited.blockers).toContainEqual(expect.objectContaining({
      code: "A4_LOCATION_INHERITS_OTHER_PLUGINS",
    }));
    const nonExact = inspectA4LocationConfig([{
      ...local,
      info: { ...a4HostConfig(spec), plugins: [{ package: spec }] },
    }], configPath, spec);
    expect(nonExact.exact).toBe(false);
    expect(nonExact.localPluginExact).toBe(false);
  });

  it("requires one unambiguous enabled inventory route with the max variant", () => {
    const exact = {
      providerID: A4_MODEL.providerID,
      modelID: A4_MODEL.id,
      enabled: true,
      variants: [{ id: A4_MODEL.variant }],
    };
    expect(inspectA4RouteInventory({ data: [exact] })).toEqual({
      matchCount: 1,
      present: true,
      variantPresent: true,
      enabled: true,
    });
    expect(inspectA4RouteInventory({ data: [{ ...exact, variants: [] }] })).toMatchObject({
      present: true,
      variantPresent: false,
    });
    expect(inspectA4RouteInventory({ data: [exact, exact] })).toMatchObject({
      matchCount: 2,
      present: false,
      variantPresent: false,
      enabled: false,
    });
  });

  it("does not let OpenCode's incidental executed=false flag override a completed custom tool", () => {
    const model = { providerID: A4_MODEL.providerID, id: A4_MODEL.id, variant: A4_MODEL.variant };
    expect(a4ToolObservations([{
      type: "assistant", id: "message", model,
      content: [{ type: "tool", id: "call", name: A4_TOOL_NAME, executed: false,
        state: { status: "completed", input: { operation: "promote" } } }],
    }])[0]).toMatchObject({ id: "call", name: A4_TOOL_NAME, status: "completed", executed: true });
  });

  it("treats plugin.list as post-step corroboration, never as a load claim alone", () => {
    const spec = "git+file:///tmp/a4-plugin";
    const directory = "/tmp/a4-plugin";
    expect(inspectA4PluginInventory({ data: [{
      id: A4_PLUGIN_ID,
      source: { type: "package", target: spec },
      state: { status: "active" },
    }] }, spec, directory)).toMatchObject({
      idCount: 1,
      sourceType: "package",
      sourceTarget: spec,
      state: "active",
      exact: true,
    });
    expect(inspectA4PluginInventory({ data: [{
      id: A4_PLUGIN_ID,
      source: { type: "package", target: `${spec}-other` },
      state: { status: "active" },
    }] }, spec, directory).exact).toBe(false);
  });

  it("generates one unmodified-API custom tool with no shell or filesystem execution", () => {
    const source = a4PluginSource("/tmp/a4.sock");
    expect(source).toContain(`id: PLUGIN_ID`);
    expect(source).toContain(A4_PLUGIN_ID);
    expect(source).toContain(A4_TOOL_NAME);
    expect(source).toContain("ctx.tool.transform");
    expect(source.match(/editor\.add\(/gu)).toHaveLength(1);
    expect(source).toContain("ctx.permission.assert");
    expect(source).not.toContain("node:child_process");
    expect(source).not.toContain("node:fs");
    expect(source).not.toContain("writeFile");
    expect(source).not.toContain("execFile");
    expect(source).not.toContain("shell");
  });

  it("reads the pinned host tool/context shapes and refuses a missing max variant", () => {
    const entries = [{
      id: "message_a4_1",
      type: "assistant",
      model: A4_MODEL,
      content: [{
        type: "tool",
        id: "call_a4_1",
        name: A4_TOOL_NAME,
        executed: true,
        state: { status: "completed", input: { operation: "promote" }, content: [] },
        time: { created: 1, ran: 2, completed: 3 },
      }],
    }];
    const [tool] = a4ToolObservations(entries);
    expect(tool).toMatchObject({
      messageID: "message_a4_1",
      id: "call_a4_1",
      name: A4_TOOL_NAME,
      executed: true,
      status: "completed",
      model: A4_MODEL,
    });
    expect(exactModelRef(A4_MODEL)).toBe(true);
    expect(exactModelRef({ ...A4_MODEL, variant: undefined })).toBe(false);
    expect(hasExactA4Permissions({ data: { permissions: [
      { action: "*", resource: "*", effect: "deny" },
      { action: A4_PERMISSION_ACTION, resource: A4_PERMISSION_RESOURCE, effect: "allow" },
    ] } })).toBe(true);
  });
});

describe("experiment A4 durable controller", () => {
  it("preserves rejection, edit invalidation, restart, identity and one scoped application", async () => {
    const root = await mkdtemp(join(tmpdir(), "experiment-a4-test-"));
    cleanup.push(root);
    const controller = new A4PromotionController(root);
    let gateway: Awaited<ReturnType<typeof startA4Gateway>> | null = null;
    try {
      const ready = await controller.prepare();
      expect(ready.rejection).toMatchObject({
        accepted: true,
        state: "rejected",
        advanceProbeCode: "E_DENIED",
      });
      expect(ready.editInvalidation).toMatchObject({
        changed: true,
        staleAttemptOneReviewCode: "E_STALE_APPROVAL",
        preApprovalAdvanceCode: "E_DENIED",
      });
      expect(ready.restart).toMatchObject({
        performed: true,
        pendingAttempt: 2,
        stateBefore: "awaiting_review",
        stateAfter: "awaiting_review",
        snapshotPreserved: true,
        taskPreserved: true,
        peerFingerprintPreserved: true,
        peerPairedAtPreserved: true,
      });
      expect(ready.approval).toMatchObject({ accepted: true, attempt: 2, state: "approved" });
      expect(ready.reviewer.fingerprint).toMatch(/^[0-9a-f]{64}$/u);

      controller.bindHostSession({
        sessionID: "session_a4_1",
        agent: A4_AGENT_ID,
        workspace: controller.workspaceDir,
      });
      expect(() => controller.bindHostSession({
        sessionID: "session_other", agent: A4_AGENT_ID, workspace: controller.workspaceDir,
      })).toThrow("binding cannot be changed");
      gateway = await startA4Gateway(controller, join(root, "a.sock"));

      const malformed = parsePromotionReply(await rawRequest(gateway.socketPath, "{\n"));
      expect(malformed).toMatchObject({ ok: false, code: "A4_REQUEST_JSON" });

      const foreign = parsePromotionReply(await request(gateway.socketPath, promotionRequest({
        sessionID: "session_other",
      })));
      expect(foreign).toMatchObject({ ok: false, code: "A4_HOST_BINDING_MISMATCH" });
      expect(controller.summary().promotion.transitionPresent).toBe(false);

      const valid = promotionRequest();
      const applied = parsePromotionReply(await request(gateway.socketPath, valid));
      expect(applied).toMatchObject({
        ok: true,
        requestID: valid.requestID,
        result: { outcome: "applied", attempt: 2 },
      });
      const replay = parsePromotionReply(await request(gateway.socketPath, valid));
      expect(replay).toMatchObject({ ok: true, result: { outcome: "already_applied" } });
      const reusedCallInAnotherMessage = parsePromotionReply(await request(gateway.socketPath, {
        ...valid, messageID: "message_other",
      }));
      expect(reusedCallInAnotherMessage).toMatchObject({
        ok: false, code: "A4_PROMOTION_SCOPE_ALREADY_APPLIED",
      });
      const secondCall = parsePromotionReply(await request(gateway.socketPath, promotionRequest({
        requestID: "call_a4_2",
        messageID: "message_a4_2",
      })));
      expect(secondCall).toMatchObject({
        ok: false,
        code: "A4_PROMOTION_SCOPE_ALREADY_APPLIED",
      });

      const final = controller.summary();
      expect(final.promotion).toMatchObject({
        attempted: true,
        outcome: "applied",
        transitionPresent: true,
        applicationCount: 1,
        replayCount: 1,
        outOfScopeReplayCount: 2,
        requestIDSha256: sha256Hex(valid.requestID),
      });
      expect(controller.gatewayRecords()).toEqual([
        expect.objectContaining({ outcome: "denied", code: "A4_HOST_BINDING_MISMATCH" }),
        expect.objectContaining({ outcome: "applied" }),
        expect.objectContaining({ outcome: "already_applied" }),
        expect.objectContaining({ outcome: "denied", code: "A4_PROMOTION_SCOPE_ALREADY_APPLIED" }),
        expect.objectContaining({ outcome: "denied", code: "A4_PROMOTION_SCOPE_ALREADY_APPLIED" }),
      ]);
    } finally {
      await gateway?.close();
      await controller.close();
    }
  });

  it("serializes concurrent calls so only one identity receives the promotion", async () => {
    const root = await mkdtemp(join(tmpdir(), "experiment-a4-race-"));
    cleanup.push(root);
    const controller = new A4PromotionController(root);
    try {
      await controller.prepare();
      controller.bindHostSession({ sessionID: "session_a4_1", agent: A4_AGENT_ID, workspace: controller.workspaceDir });
      const [first, second] = await Promise.all([
        controller.handlePromotion(promotionRequest()),
        controller.handlePromotion(promotionRequest({ requestID: "call_other", messageID: "message_other" })),
      ]);
      expect(first).toMatchObject({ ok: true, result: { outcome: "applied" } });
      expect(second).toMatchObject({ ok: false, code: "A4_PROMOTION_SCOPE_ALREADY_APPLIED" });
      expect(controller.summary().promotion.applicationCount).toBe(1);
    } finally {
      await controller.close();
    }
  });

  it("documents that an unreported workspace edit is not checked by the A4 snapshot promotion", async () => {
    const root = await mkdtemp(join(tmpdir(), "experiment-a4-unreported-edit-"));
    cleanup.push(root);
    const controller = new A4PromotionController(root);
    try {
      const prepared = await controller.prepare();
      await writeFile(join(controller.workspaceDir, "candidate", "promotion.json"), "unreported edit\n");
      controller.bindHostSession({ sessionID: "session_a4_1", agent: A4_AGENT_ID, workspace: controller.workspaceDir });
      const reply = await controller.handlePromotion(promotionRequest());
      // The authorized effect references the previously frozen snapshot. A4 is
      // not a watcher and does not attest the current mutable workspace.
      expect(reply).toMatchObject({ ok: true, result: {
        outcome: "applied", snapshotDigest: prepared.approval.snapshotDigest,
      } });
    } finally {
      await controller.close();
    }
  });
});
