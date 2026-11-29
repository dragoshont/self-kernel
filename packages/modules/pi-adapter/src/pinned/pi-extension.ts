/**
 * PINNED FOREIGN SOURCE (fixture).
 *
 * This file stands in for the original Pi extension source used in the
 * experiment. It is intentionally written against Pi's hook API, not against
 * this kernel. The adapter must translate this surface without rewriting it.
 *
 * Pinned revision: pi-fixture@9f3c2a1 (recorded in the adapter manifest).
 */

export interface PiToolEvent {
  tool: string;
  input: Record<string, unknown>;
}

export type PiHookResult =
  | { block?: boolean; reason?: string }
  | undefined
  | void;

export interface PiApi {
  on(event: string, handler: (event: unknown) => unknown): void;
  log(message: string): void;
}

export const PINNED_REVISION = "pi-fixture@9f3c2a1";

export default function activate(pi: PiApi): void {
  pi.on("session:start", () => {
    pi.log("pinned pi extension activated");
  });

  pi.on("tool:before", (raw) => {
    const event = raw as PiToolEvent;
    const command = event.input["command"];
    if (
      event.tool === "shell" &&
      typeof command === "string" &&
      /(^|\s)rm\s+-rf(\s|$)/.test(command)
    ) {
      return { block: true, reason: "blocked destructive shell command" };
    }
    const path = event.input["path"];
    if (
      event.tool === "write" &&
      typeof path === "string" &&
      (path === ".git" || path.startsWith(".git/"))
    ) {
      return { block: true, reason: "refusing to write inside .git" };
    }
    return { block: false };
  });

  pi.on("tool:after", (raw) => {
    const event = raw as PiToolEvent;
    pi.log(`tool ${event.tool} completed`);
  });
}
