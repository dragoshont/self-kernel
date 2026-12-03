// Child entry for the import-resolution probe. Registers the resolve hook, then
// imports ONLY the bare `@self/kernel` and `@self/contracts` specifiers. Records
// a small JSON summary to stdout. It never touches models, providers, the CLI,
// credentials or the network.

import { register } from "node:module";

register(new URL("./probe-loader.mjs", import.meta.url).href);

let entryUrl = null;
let contractsUrl = null;
let kernelExports = 0;
let contractsExports = 0;
let loaded = false;
let error = null;

try {
  entryUrl = import.meta.resolve("@self/kernel");
  contractsUrl = import.meta.resolve("@self/contracts");
  const kernel = await import("@self/kernel");
  const contracts = await import("@self/contracts");
  kernelExports = Object.keys(kernel).length;
  contractsExports = Object.keys(contracts).length;
  loaded = true;
} catch (err) {
  error = {
    name: err && err.name ? err.name : "Error",
    code: err && err.code ? err.code : null,
    message: err && err.message ? String(err.message).slice(0, 300) : String(err),
  };
}

process.stdout.write(
  JSON.stringify({
    ok: loaded,
    entryUrl: entryUrl?.includes("/packages/kernel/dist/") ? "<baseline>/packages/kernel/dist/index.js" : null,
    contractsUrl: contractsUrl?.includes("/packages/contracts/dist/") ? "<baseline>/packages/contracts/dist/index.js" : null,
    kernelExports,
    contractsExports,
    error,
  }) + "\n",
);
