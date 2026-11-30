import { KernelError } from "@self/kernel";
import { expect, it, vi } from "vitest";
import {
  createNativePermissionBridge,
  type NativePermissionEvaluation,
} from "@self/module-opencode-adapter/native-bridge";

it("C09-25 correlates the policy reply, fails closed, and preserves native permission authority", async () => {
  const request = vi.fn();
  const evaluate = createNativePermissionBridge({
    transport: { request },
    action: "fixture_marker",
    runId: "run-fixture",
    worker: { kernelId: "kernel-fixture", identity: "worker", roles: ["worker"] },
    timeoutMs: 500,
    onDecision() { throw new Error("observations are best effort"); },
  });
  const input: NativePermissionEvaluation = {
    sessionID: "session-fixture",
    action: "fixture_marker",
    resources: ["echo fixture"],
    source: { type: "tool", id: "call-fixture" },
    effect: "allow",
  };

  request.mockResolvedValueOnce({ actionId: "call-fixture", decision: { kind: "allow" } });
  const pending = { ...input, effect: "ask" as const, message: "Native approval needed" };
  await evaluate(pending);
  expect(pending).toMatchObject({ effect: "ask", message: "Native approval needed" });
  expect(request).toHaveBeenCalledWith(
    "policy.evaluate.v1",
    expect.objectContaining({ action: { actionId: "call-fixture", kind: "shell", payload: { command: "echo fixture" } } }),
    { traceId: "call-fixture", timeoutMs: 500 },
  );

  const explicitlyDenied = { ...input, effect: "deny" as const, message: "Native veto" };
  await evaluate(explicitlyDenied);
  expect(explicitlyDenied).toMatchObject({ effect: "deny", message: "Native veto" });
  expect(request).toHaveBeenCalledTimes(1);

  request.mockResolvedValueOnce({ actionId: "different-call", decision: { kind: "allow" } });
  request.mockResolvedValueOnce({ actionId: "call-fixture", decision: { kind: "invalid" } });
  request.mockRejectedValueOnce(new KernelError("E_TIMEOUT", "fixture timeout"));
  for (let index = 0; index < 3; index += 1) {
    const event = { ...input };
    await evaluate(event);
    expect(event).toMatchObject({ effect: "deny", message: "Kernel authorization unavailable" });
  }
});
