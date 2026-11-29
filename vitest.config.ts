import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@self/contracts": `${root}packages/contracts/src/index.ts`,
      "@self/kernel": `${root}packages/kernel/src/index.ts`,
      "@self/module-review-policy": `${root}packages/modules/review-policy/src/index.ts`,
      "@self/module-peer-a2a": `${root}packages/modules/peer-a2a/src/index.ts`,
      "@self/module-pi-adapter": `${root}packages/modules/pi-adapter/src/index.ts`,
      "@self/module-observability": `${root}packages/modules/observability/src/index.ts`,
    },
  },
  test: {
    include: ["packages/**/*.test.ts", "packages/conformance/**/*.test.ts"],
    testTimeout: 30_000,
    hookTimeout: 30_000,
    pool: "forks",
  },
});
