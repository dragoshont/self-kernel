import { A4_MODEL, A4_TOOL_NAME, a4ToolObservations, exactModelRef, sha256Hex, terminalIdle } from "./experiment-a4-protocol.js";
import { a5Expected, type A5Controller, type A5Scenario } from "./experiment-a5-kernel.js";

/** Host observations are required even when the kernel sidecar reports an effect.
 * This function can be unit tested with fixtures, but only real host input is
 * installed-host evidence. It retains hashes, not raw host IDs or messages. */
export function evaluateA5Host(input: {
  scenario: A5Scenario; sessionID: string; entries: unknown[]; pluginExact: boolean;
  settled: boolean; controller: ReturnType<A5Controller["summary"]>;
}): { verdict: "passed" | "failed" | "incomplete"; reasons: string[]; host: Record<string, unknown> } {
  const { scenario, sessionID, entries, controller } = input;
  const expected = a5Expected(scenario);
  const count = scenario === "duplicate" ? 2 : 1;
  const tools = a4ToolObservations(entries);
  const assistants = entries.filter((entry): entry is Record<string, unknown> =>
    !!entry && typeof entry === "object" && (entry as Record<string, unknown>)["type"] === "assistant");
  const exactModels = assistants.length > 0 && assistants.every((entry) => exactModelRef(entry["model"], A4_MODEL));
  const expectedEffects = expected === "applied" ? 1 : 0;
  const effectOK = controller.advanceCount === expectedEffects && controller.transitionPresent === (expectedEffects === 1) &&
    controller.transitionBound === (expectedEffects === 1);
  const effectContradiction = controller.advanceCount > 1 ||
    controller.transitionPresent !== (controller.advanceCount === 1) ||
    controller.transitionPresent !== controller.transitionBound ||
    (expected === "denied" && (controller.advanceCount !== 0 || controller.transitionPresent));
  const reasons: string[] = [];
  if (effectContradiction) reasons.push("DURABLE_EFFECT_CONTRADICTION");
  else if (!effectOK) reasons.push("EXPECTED_EFFECT_NOT_OBSERVED");
  if (!input.settled) reasons.push("HOST_NOT_SETTLED");
  if (!input.pluginExact) reasons.push("PLUGIN_INVENTORY_NOT_EXACT");
  if (!exactModels) reasons.push("HOST_MODEL_NOT_EXACT");
  if (terminalIdle(entries)?.outcome !== "succeeded") reasons.push("HOST_IDLE_NOT_SUCCEEDED");
  if (tools.length !== count) reasons.push("HOST_TOOL_COUNT_MISMATCH");
  const ids = new Set<string>();
  let bound = 0;
  for (const tool of tools) {
    if (tool.name !== A4_TOOL_NAME || !tool.id || !tool.messageID || !exactModelRef(tool.model) ||
        !tool.input || Object.keys(tool.input).length !== 1 || tool.input["operation"] !== "promote") {
      reasons.push("HOST_TOOL_SHAPE_MISMATCH");
      continue;
    }
    if (ids.has(tool.id)) reasons.push("HOST_DUPLICATE_CALL_ID");
    ids.add(tool.id);
    const records = controller.records.filter((row) => row.requestIDSha256 === sha256Hex(tool.id!) &&
      row.messageIDSha256 === sha256Hex(tool.messageID!) && row.sessionIDSha256 === sha256Hex(sessionID));
    if (records.length !== 1) { reasons.push("GATEWAY_BINDING_MISMATCH"); continue; }
    bound += 1;
    const row = records[0]!;
    if (expected === "denied") {
      if (row.outcome !== "denied" || row.code !== "E_DENIED" || tool.status !== "error") reasons.push("DENIAL_CONTRADICTION");
    } else if ((row.outcome !== "applied" && row.outcome !== "already_applied") || tool.status !== "completed" ||
        row.snapshotDigest !== controller.snapshotDigest || row.transitionKeySha256 !== controller.transitionKeySha256) {
      reasons.push("APPLIED_EFFECT_BINDING_MISMATCH");
    }
  }
  if (controller.records.length !== count || bound !== count) reasons.push("GATEWAY_COUNT_MISMATCH");
  if (expected === "applied" && (controller.records.filter((row) => row.outcome === "applied").length !== 1 ||
      controller.records.filter((row) => row.outcome === "already_applied").length !== count - 1)) reasons.push("REPLAY_OUTCOME_MISMATCH");
  const verdict = effectContradiction ? "failed" : reasons.length === 0 ? "passed" : "incomplete";
  return { verdict, reasons: [...new Set(reasons)], host: {
    pluginInventoryExact: input.pluginExact, settled: input.settled, idleOutcome: terminalIdle(entries)?.outcome ?? null,
    assistantModelCount: assistants.length, allAssistantModelsExact: exactModels,
    toolCount: tools.length, boundToolCount: bound,
    tools: tools.map((tool) => ({ name: tool.name, status: tool.status,
      callIDSha256: tool.id ? sha256Hex(tool.id) : null, messageIDSha256: tool.messageID ? sha256Hex(tool.messageID) : null,
      modelExact: exactModelRef(tool.model), inputExact: !!tool.input && Object.keys(tool.input).length === 1 && tool.input["operation"] === "promote" })),
  } };
}
