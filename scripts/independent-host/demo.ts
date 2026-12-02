import { mkdir, readFile, readdir } from "node:fs/promises";
import { platform, release, arch } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256Hex } from "@self/contracts";
import { ephemeralReviewer } from "./fixtures.js";
import { openIndependentDriver, runBehavioralScenarios } from "./scenarios.js";
import { freshFixtureDirectory, removeFixtureDirectory } from "./temporary-state.js";

const args = process.argv.slice(2);
const retained = args.includes("--state-dir");
const index = args.indexOf("--state-dir");
const supplied = retained ? args[index + 1] : undefined;
if (retained && (!supplied || supplied.startsWith("--"))) throw new Error("--state-dir needs a NEW directory");
const directory = supplied ?? await freshFixtureDirectory();
if (retained) await mkdir(directory); // Refuse to overwrite an existing directory.
const reviewer = ephemeralReviewer();
try {
  const independent = await runBehavioralScenarios(openIndependentDriver, join(directory, "independent"), reviewer);
  let reference: Awaited<ReturnType<typeof runBehavioralScenarios>> | undefined;
  if (args.includes("--compare-reference")) {
    const { openReferenceDriver } = await import("./reference-client.js");
    reference = await runBehavioralScenarios(openReferenceDriver, join(directory, "reference"), reviewer);
  }
  let crashEvidence;
  if (args.includes("--crash-checks")) {
    const { runCrashScenario } = await import("./crash-scenario.js");
    crashEvidence = await runCrashScenario(join(directory, "crash-checks"), reviewer);
  }
  const root = new URL("../../", import.meta.url);
  const entryUrl = import.meta.resolve("@self/module-review-policy");
  const measuredInputs = [
    "docs/contract.md",
    ...["index", "interfaces", "canonical", "capabilities", "errors", "module-abi", "manifest", "manifest-schema", "messages", "version"].map((name) => `packages/contracts/src/${name}.ts`),
    "packages/contracts/package.json", "packages/modules/review-policy/src/index.ts", "packages/modules/review-policy/package.json",
    "packages/kernel/package.json", "packages/kernel/src/kernel.ts", "packages/kernel/src/store.ts",
    "packages/modules/peer-a2a/src/service.ts", "package.json", "package-lock.json", "tsconfig.base.json", "vitest.config.ts",
    "packages/conformance/test/independent-host.test.ts", "packages/conformance/test/reviewer-pairing.test.ts",
    "packages/conformance/test/kernel-gate.test.ts", "packages/conformance/test/contract-boundary.test.ts",
    "packages/conformance/test/peer-a2a.test.ts",
    ...(await readdir(new URL("./", import.meta.url))).filter((name) => /\.(?:ts|mjs|json|md)$/.test(name)).map((name) => `scripts/independent-host/${name}`),
  ];
  const digests = Object.fromEntries(await Promise.all(measuredInputs.map(async (path) => [path, sha256Hex(await readFile(new URL(path, root)))])));
  const runtimeEntry = fileURLToPath(entryUrl);
  console.log(JSON.stringify({
    experiment: "independent-publisher-public-contract-0.1",
    result: "PASSED",
    environment: { platform: platform(), release: release(), arch: arch(), node: process.version },
    transport: { hostedCalls: 0, models: 0, networkPorts: 0, review: "in-memory ES256 fixture; no mTLS" },
    provenance: { inputs: digests, extensionRuntimeEntrySha256: sha256Hex(await readFile(runtimeEntry)) },
    independent, reference, crashEvidence,
    integrationSurface: {
      operation: "publish frozen bytes to one local release catalog", operationsPerDatabase: 1, mandatoryPolicyProviders: 1,
      consumedExtensionMethods: ["init", "handle", "shutdown"], consumedInitProperties: ["grants"], consumedCallProperties: ["signal"],
      publicPayload: "MilestonePolicyRequest", servicesActuallyCalledByUnchangedExtension: [],
      requiredServiceDeclaredButNotCalledByThisRevision: "artifact.snapshot.read.v1",
      shimProfile: "consumed-only structural ABI; not a full ModuleInitContext implementation",
      verifierMethods: ["verify", "current"], hostTables: ["host_state", "publications", "protected_commits"],
      sourceLines: Object.fromEntries(await Promise.all(["host.ts", "verifier.ts", "review-policy.ts", "reference-client.ts"].map(async (name) => [name, (await readFile(new URL(name, import.meta.url), "utf8")).trimEnd().split("\n").length]))),
    },
    claims: {
      independentMechanism: true, fullyKernelDependencyFreeIntegratedProcess: !args.includes("--compare-reference"),
      referenceComparison: reference
        ? "same policy and scenario steps completed; effects differ; no mTLS"
        : "not requested",
      independentOrganizationOrResearchSignoff: false, generalContractConformance: false,
      crashChecks: crashEvidence ? "executed: separate-process SIGKILL pending, pre-COMMIT, post-COMMIT-before-normal-reply, then durable replay" : "not requested; use --crash-checks or independent-host.test.ts",
    },
    stateRetained: retained,
  }, null, 2));
} finally {
  if (!retained) await removeFixtureDirectory(directory);
}
