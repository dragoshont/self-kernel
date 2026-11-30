/**
 * PINNED FOREIGN SOURCE (fixture).
 *
 * This file stands in for the original OpenCode plugin source used in the
 * experiment. It is intentionally written against OpenCode's plugin hook
 * surface (`ctx.permission.hook("evaluate", ...)`, as published by
 * `@opencode/plugin`), NOT against this kernel. The adapter must drive this
 * surface without rewriting it.
 *
 * The types below are a hand-transcription of the published OpenCode surface
 * that this fixture touches, pinned to `@opencode/plugin@2.4.3`. They are
 * kept here so the fixture compiles without depending on the OpenCode runtime,
 * exactly as the Pi fixture transcribes Pi's hook API.
 *
 * Pinned revision: opencode-plugin@2.4.3 (recorded in the adapter manifest).
 */

/** Effect values OpenCode's permission evaluator exposes on an evaluate event. */
export type OpenCodeEffect = "allow" | "ask" | "deny";

/**
 * The subset of `@opencode/plugin`'s `PermissionEvaluation` that a permission
 * gate reads and writes. Transcribed from
 * `@opencode/plugin@2.4.3/dist/promise/permission.d.ts`.
 */
export interface OpenCodePermissionEvaluation {
  readonly sessionID: string;
  readonly action: string;
  readonly resources: ReadonlyArray<string>;
  readonly metadata?: Record<string, unknown>;
  effect: OpenCodeEffect;
  message?: string;
}

export type OpenCodeEvaluateHandler = (
  event: OpenCodePermissionEvaluation,
) => void | Promise<void>;

/** Only the `evaluate` hook name is part of the permission gate surface. */
export interface OpenCodePermissionApi {
  hook(name: "evaluate", handler: OpenCodeEvaluateHandler): void | Promise<void>;
}

export interface OpenCodePluginCtx {
  readonly permission: OpenCodePermissionApi;
}

export interface OpenCodePlugin {
  readonly id: string;
  setup(ctx: OpenCodePluginCtx): void | Promise<void>;
}

export const PINNED_REVISION = "opencode-plugin@2.4.3";

/**
 * A permission gate that mirrors the experiment's native OpenCode plugin:
 * it denies recursive force-deletes (`rm -rf`) at the permission layer by
 * mutating the evaluation effect, and leaves every other action untouched.
 */
const gate: OpenCodePlugin = {
  id: "self.permission-gate",
  async setup(ctx) {
    await ctx.permission.hook("evaluate", (event) => {
      if (
        event.action === "bash" &&
        event.resources.some((resource) => /(^|\s)rm\s+-rf(\s|$)/.test(resource))
      ) {
        event.effect = "deny";
        event.message = "Dangerous command blocked";
      }
    });
  },
};

export default gate;
