import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";
import { relative } from "node:path";

// Resolution metadata only. The probe never inspects implementation source.
const root = fileURLToPath(new URL("../../", import.meta.url));
const edges = [];
const hooks = registerHooks({
  resolve(specifier, context, nextResolve) {
    const result = nextResolve(specifier, context);
    edges.push({ parent: context.parentURL, specifier, url: result.url });
    return result;
  },
});
const core = process.argv.includes("--core");
await import(core ? "./host.ts" : "@self/module-review-policy");
hooks.deregister();
const local = (url) => url?.startsWith("file:") ? relative(root, fileURLToPath(url)).replaceAll("\\", "/") : url;
const kernelEdges = edges.filter((edge) => local(edge.url)?.startsWith("packages/kernel/"));
console.log(JSON.stringify({
  mode: core ? "independent-core-only" : "unchanged-extension-import",
  contractModulesResolved: [...new Set(edges.map((edge) => local(edge.url)).filter((path) => path?.startsWith("packages/contracts/")))].sort(),
  thirdPartyPackagesResolved: [...new Set(edges.map((edge) => local(edge.url)?.match(/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)/)?.[1]).filter(Boolean))].sort(),
  kernelModulesResolved: [...new Set(kernelEdges.map((edge) => local(edge.url)))].sort(),
  kernelBuiltinImports: [...new Set(edges.filter((edge) => local(edge.parent)?.startsWith("packages/kernel/") && edge.url.startsWith("node:")).map((edge) => edge.url))].sort(),
  probeInvokesKernelMechanism: false,
  note: "Resolve metadata measures module loading, not function execution or independence of the whole integrated process.",
}, null, 2));
