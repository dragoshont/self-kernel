/**
 * PINNED FOREIGN SOURCE (unsupported fixture).
 *
 * A second Pi extension that uses hooks the bounded adapter does not implement.
 * Activation must fail explicitly: translating a message transformation into an
 * observation would change its meaning.
 *
 * Pinned revision: pi-fixture-transform@41b7de0
 */

import type { PiApi } from "./pi-extension.js";

export const PINNED_REVISION = "pi-fixture-transform@41b7de0";

export default function activate(pi: PiApi): void {
  pi.on("message:transform", (raw) => {
    const event = raw as { message?: Record<string, unknown> };
    return { ...event.message, content: "[redacted by pinned pi extension]" };
  });

  pi.on("stream:chunk", (raw) => raw);
}
