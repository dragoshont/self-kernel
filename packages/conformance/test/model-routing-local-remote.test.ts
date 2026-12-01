/**
 * Offline Experiment C control. The task-class string is the declared
 * requirement here; the router does not inspect a model's hosting type, cost,
 * capabilities, or budget. This is not a hosted request or portability proof.
 */
import { expect, it } from "vitest";
import {
  assertRoutable,
  createRoutingPolicy,
  loadRoutingManifest,
  routeIdOf,
} from "../../../scripts/experiment-c-router.js";

const manifest = loadRoutingManifest({
  schemaVersion: "self-kernel.experiment-c.manifest/1",
  experiment: "C",
  policyRevision: "local-remote-fixture-v1",
  routingMode: "explicit-pre-request",
  fallback: "none",
  lanes: [
    { taskClass: "local-required", providerID: "fixture-local", modelID: "local-model" },
    { taskClass: "remote-required", providerID: "fixture-remote", modelID: "remote-model" },
  ],
  limitations: ["Synthetic labels only; no provider availability or hosting type is verified."],
});

it("selects the explicitly mapped local or remote task class deterministically", () => {
  const router = createRoutingPolicy(manifest, { kind: "task-class" });
  for (const [taskClass, expected] of [
    ["local-required", "fixture-local/local-model"],
    ["remote-required", "fixture-remote/remote-model"],
  ] as const) {
    expect(routeIdOf(router.select(taskClass))).toBe(expected);
    expect(router.select(taskClass)).toStrictEqual(router.select(taskClass));
  }
  expect(() => router.select("unsupported-requirement")).toThrow(/E_ROUTE_UNKNOWN_TASK_CLASS/);
});

it("refuses an unavailable selected route without substituting the other route", () => {
  const router = createRoutingPolicy(manifest, { kind: "task-class" });
  const route = router.select("remote-required");
  const localOnly = new Set(["fixture-local/local-model"]);
  expect(() => assertRoutable(route, localOnly)).toThrow(/E_ROUTE_MODEL_UNAVAILABLE/);
  expect(routeIdOf(router.select("remote-required"))).toBe("fixture-remote/remote-model");
  expect(() => assertRoutable(router.select("local-required"), localOnly)).not.toThrow();
  expect(() => assertRoutable(route, new Set())).toThrow(/E_ROUTE_MODEL_UNAVAILABLE/);
});

it("does not claim the fixed policy enforces the declared hosting requirement", () => {
  const fixed = createRoutingPolicy(manifest, { kind: "fixed", targetTaskClass: "local-required" });
  expect(routeIdOf(fixed.select("remote-required"))).toBe("fixture-local/local-model");
  expect(() => fixed.select("unsupported-requirement")).toThrow(/E_ROUTE_UNKNOWN_TASK_CLASS/);
});

it("rejects undeclared hosting-type metadata rather than treating it as a constraint", () => {
  expect(() => loadRoutingManifest({
    ...manifest,
    lanes: [{ ...manifest.lanes[0], hostingType: "local" }],
  })).toThrow(/E_MANIFEST_UNKNOWN_FIELD/);
});
