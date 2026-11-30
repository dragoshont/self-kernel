#!/usr/bin/env node

import { isIP } from "node:net";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { arch, platform, release } from "node:os";
import { once } from "node:events";
import { isSignedReviewResult, type SignedReviewResult } from "@self/contracts";
import {
  Kernel,
  KernelError,
  Store,
  type ObligationRecord,
} from "@self/kernel";
import {
  createReviewPolicyModule,
  REVIEW_POLICY_MANIFEST,
} from "@self/module-review-policy";
import {
  A2APeerService,
  A2AReviewerService,
  PeerCertificateStore,
  PeerRegistry,
  defaultArtifactReviewer,
  loadOrCreateIdentity,
  type KernelIdentity,
  type ReviewerServiceHandle,
} from "@self/module-peer-a2a";
import { createPiAdapter } from "@self/module-pi-adapter";
import { createJsonlObservationSink } from "@self/module-observability";

interface Flags {
  [name: string]: string | undefined;
}

interface ParsedArgs {
  command: string;
  flags: Flags;
}

function parseArgs(argv: string[]): ParsedArgs {
  const command = argv[0] && !argv[0].startsWith("-") ? argv[0] : "demo";
  const offset = command === argv[0] ? 1 : 0;
  const flags: Flags = {};
  for (let index = offset; index < argv.length; index += 1) {
    const token = argv[index]!;
    if (token === "--help" || token === "-h") {
      flags.help = "true";
      continue;
    }
    if (!token.startsWith("--")) throw new Error(`unexpected argument ${token}`);
    const equal = token.indexOf("=");
    if (equal >= 0) {
      flags[token.slice(2, equal)] = token.slice(equal + 1);
      continue;
    }
    const name = token.slice(2);
    const next = argv[index + 1];
    if (!next || next.startsWith("--")) {
      flags[name] = "true";
    } else {
      flags[name] = next;
      index += 1;
    }
  }
  return { command, flags };
}

function value(flags: Flags, name: string, fallback?: string): string {
  const found = flags[name] ?? fallback;
  if (found === undefined || found.length === 0) {
    throw new Error(`missing required --${name}`);
  }
  return found;
}

function numberValue(flags: Flags, name: string, fallback: number): number {
  const raw = flags[name];
  if (raw === undefined) return fallback;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error(`--${name} must be an integer from 1 to 65535`);
  }
  return parsed;
}

function durationValue(flags: Flags, name: string, maxMs: number): number {
  const raw = flags[name];
  if (raw === undefined) return 0;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > maxMs) {
    throw new Error(`--${name} must be an integer from 0 to ${maxMs}`);
  }
  return parsed;
}

function optionalValues(flags: Flags, name: string): string[] {
  const raw = flags[name];
  return raw ? raw.split(",").map((part) => part.trim()).filter(Boolean) : [];
}

function tlsNames(host?: string): { dnsNames?: string[]; ipAddresses?: string[] } {
  if (!host) return {};
  return isIP(host) ? { ipAddresses: [host] } : { dnsNames: [host] };
}

function environment() {
  return {
    platform: platform(),
    release: release(),
    arch: arch(),
    node: process.version,
    experimentalContract: "self.kernel@0.1.0",
  };
}

function publicIdentity(identity: KernelIdentity) {
  return {
    kernelId: identity.kernelId,
    spiffeId: identity.spiffeId,
    trustDomain: identity.trustDomain,
    roles: identity.roles,
    fingerprint: identity.fingerprint,
  };
}

async function readCert(path: string): Promise<string> {
  const cert = await readFile(resolve(path), "utf8");
  if (!cert.includes("BEGIN CERTIFICATE")) {
    throw new Error(`${path} is not a PEM certificate`);
  }
  return cert;
}

async function ensureSource(sourceDir: string, generated: boolean): Promise<string> {
  const dir = resolve(sourceDir);
  await mkdir(join(dir, "src"), { recursive: true });
  if (generated) {
    await writeFile(join(dir, "src", "main.ts"), "export const answer = 42;\n");
    await writeFile(join(dir, "test-trace.txt"), "PASS: 42 tests\n");
    await writeFile(
      join(dir, "README.md"),
      "# Reference snapshot\nThis snapshot is evidence for the review demo.\n",
    );
  }
  return dir;
}

async function identityCommand(flags: Flags): Promise<void> {
  if (flags.help) {
    console.log(
      "identity --state-dir DIR --kernel-id ID --roles worker[,reviewer] [--advertise-host HOST] [--tls-dns A,B] [--tls-ip A,B]",
    );
    return;
  }
  const stateDir = resolve(value(flags, "state-dir"));
  const kernelId = value(flags, "kernel-id");
  const advertiseHost = flags["advertise-host"];
  const identity = await loadOrCreateIdentity({
    dir: join(stateDir, "identity"),
    kernelId,
    trustDomain: flags["trust-domain"] ?? "self.local",
    roles: (flags.roles ?? "worker")
      .split(",")
      .map((role) => role.trim())
      .filter(Boolean),
    dnsNames: [
      ...(tlsNames(advertiseHost).dnsNames ?? []),
      ...optionalValues(flags, "tls-dns"),
    ],
    ipAddresses: [
      ...(tlsNames(advertiseHost).ipAddresses ?? []),
      ...optionalValues(flags, "tls-ip"),
    ],
  });
  await writeFile(
    join(stateDir, "identity", "public.json"),
    `${JSON.stringify(publicIdentity(identity), null, 2)}\n`,
    { mode: 0o644 },
  );
  console.log(
    JSON.stringify(
      {
        ...publicIdentity(identity),
        cert: join(stateDir, "identity", "cert.pem"),
        privateKeyKeptAt: join(stateDir, "identity", "key.pem"),
      },
      null,
      2,
    ),
  );
}

async function reviewerCommand(flags: Flags): Promise<void> {
  if (flags.help) {
    console.log(
      "reviewer --state-dir DIR --worker-cert FILE --worker-endpoint URL [--listen-host HOST] [--listen-port PORT] [--advertise-host HOST] [--review-delay-ms MS]", 
    );
    return;
  }
  const stateDir = resolve(value(flags, "state-dir"));
  const kernelId = flags["kernel-id"] ?? "reviewer-1";
  const workerId = flags["worker-id"] ?? "worker-1";
  const advertiseHost = flags["advertise-host"];
  const identity = await loadOrCreateIdentity({
    dir: join(stateDir, "identity"),
    kernelId,
    trustDomain: flags["trust-domain"] ?? "self.local",
    roles: ["reviewer"],
    ...tlsNames(advertiseHost),
  });
  const workerCert = await readCert(value(flags, "worker-cert"));
  const workerEndpoint = value(flags, "worker-endpoint");
  const reviewDelayMs = durationValue(flags, "review-delay-ms", 30_000);
  const store = Store.open(join(stateDir, "peers.db"));
  const certs = new PeerCertificateStore(join(stateDir, "peer-certs.db"));
  const registry = new PeerRegistry(store, certs);
  registry.pair({
    peerId: workerId,
    certPem: workerCert,
    roles: ["worker"],
    endpoint: workerEndpoint,
  });
  const service = new A2AReviewerService({
    identity,
    registry,
    certStore: certs,
    stateDir,
    listenHost: flags["listen-host"] ?? "0.0.0.0",
    listenPort: numberValue(flags, "listen-port", 9444),
    advertiseHost,
    reviewer:
      reviewDelayMs > 0
        ? async (task, context) => {
            await new Promise<void>((resolve, reject) => {
              const timer = setTimeout(() => {
                cleanup();
                resolve();
              }, reviewDelayMs);
              const abort = (): void => {
                cleanup();
                reject(context.signal.reason);
              };
              const cleanup = (): void => {
                clearTimeout(timer);
                context.signal.removeEventListener("abort", abort);
              };
              if (context.signal.aborted) abort();
              else context.signal.addEventListener("abort", abort, { once: true });
            });
            return defaultArtifactReviewer(task, context);
          }
        : undefined,
  });
  const handle = await service.start();
  await writeFile(
    join(stateDir, "ready.json"),
    `${JSON.stringify(
      {
        endpoint: handle.endpoint,
        identity: publicIdentity(identity),
        worker: { peerId: workerId, endpoint: workerEndpoint },
        reviewDelayMs,
        environment: environment(),
      },
      null,
      2,
    )}\n`,
  );
  console.log(
    JSON.stringify(
      {
        status: "reviewer-ready",
        endpoint: handle.endpoint,
        ...publicIdentity(identity),
      },
      null,
      2,
    ),
  );
  await waitForShutdown();
  await handle.close();
  certs.close();
  store.close();
}

async function waitForShutdown(): Promise<void> {
  const controller = new AbortController();
  const stop = (): void => controller.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    await Promise.race([
      once(controller.signal, "abort").then(() => undefined),
      new Promise<never>(() => undefined),
    ]);
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}

async function workerCommand(flags: Flags): Promise<void> {
  if (flags.help) {
    console.log(
      "worker --state-dir DIR --source DIR --reviewer-cert FILE --reviewer-endpoint URL [--listen-host HOST] [--listen-port PORT] [--advertise-host HOST] [--resume] [--crash-after-advance]", 
    );
    return;
  }
  const stateDir = resolve(value(flags, "state-dir"));
  const kernelId = flags["kernel-id"] ?? "worker-1";
  const reviewerId = flags["reviewer-id"] ?? "reviewer-1";
  const advertiseHost = flags["advertise-host"];
  const workerIdentity = await loadOrCreateIdentity({
    dir: join(stateDir, "identity"),
    kernelId,
    trustDomain: flags["trust-domain"] ?? "self.local",
    roles: ["worker"],
    ...tlsNames(advertiseHost),
  });
  const source = await ensureSource(value(flags, "source"), false);
  const result = await runWorker({
    stateDir,
    kernelId,
    reviewerId,
    workerIdentity,
    source,
    reviewerCert: await readCert(value(flags, "reviewer-cert")),
    reviewerEndpoint: value(flags, "reviewer-endpoint"),
    listenHost: flags["listen-host"] ?? "0.0.0.0",
    listenPort: numberValue(flags, "listen-port", 9443),
    advertiseHost,
    runId: flags["run-id"] ?? `run_${Date.now()}`,
    milestoneId: flags.milestone ?? "m1",
    resume: flags.resume === "true",
    crashAfterAdvance: flags["crash-after-advance"] === "true",
  });
  await writeEvidence(stateDir, result);
  console.log(JSON.stringify(result, null, 2));
}

interface WorkerRunOptions {
  stateDir: string;
  kernelId: string;
  reviewerId: string;
  workerIdentity: KernelIdentity;
  source: string;
  reviewerCert: string;
  reviewerEndpoint: string;
  listenHost: string;
  listenPort: number;
  advertiseHost?: string;
  runId: string;
  milestoneId: string;
  resume?: boolean;
  /** Experiment seam: SIGKILL the process after the durable advance commits. */
  crashAfterAdvance?: boolean;
}

async function runWorker(options: WorkerRunOptions) {
  const startupStart = performance.now();
  const sink = createJsonlObservationSink({
    path: join(options.stateDir, "observations.jsonl"),
    fsync: true,
  });
  let peer: A2APeerService | undefined;
  let kernel: Kernel | undefined;
  const certs = new PeerCertificateStore(join(options.stateDir, "peer-certs.db"));
  try {
    peer = undefined;
    kernel = Kernel.open({
      kernelId: options.kernelId,
      stateDir: join(options.stateDir, "kernel"),
      review: {
        requestReview: (request, restrictions) => {
          if (!peer) throw new Error("peer service not started");
          return peer.requestReview(request, restrictions);
        },
        verifyResult: (signed) => {
          if (!peer) throw new Error("peer service not started");
          return peer.verifyResult(signed);
        },
      },
      observations: sink,
      workerSpiffeId: options.workerIdentity.spiffeId,
      reviewerIds: [options.reviewerId],
      trustDomain: options.workerIdentity.trustDomain,
      peerId: options.reviewerId,
      capabilityPolicy: (request) =>
        request.capability === "artifact.read" && request.scope === "current-run",
    });
    const registry = new PeerRegistry(kernel.store, certs);
    registry.pair({
      peerId: options.reviewerId,
      certPem: options.reviewerCert,
      roles: ["reviewer"],
      endpoint: options.reviewerEndpoint,
    });
    peer = new A2APeerService({
      identity: options.workerIdentity,
      registry,
      certStore: certs,
      artifacts: kernel.artifacts,
      store: kernel.store,
      reviewerId: options.reviewerId,
      listenHost: options.listenHost,
      listenPort: options.listenPort,
      advertiseHost: options.advertiseHost,
    });
    const listening = await peer.start();

    kernel.createRun({
      runId: options.runId,
      workerKernelId: options.kernelId,
      workerIdentity: options.workerIdentity.spiffeId,
      roles: ["worker"],
    });
    kernel.registerModule(createReviewPolicyModule({ evidence: ["snapshot-digest", "test-trace"] }));
    kernel.registerModule(createPiAdapter());
    const activation = await kernel.activateAll("run.start");
    if (activation.failed.length > 0) {
      throw new Error(`activation failed: ${JSON.stringify(activation.failed)}`);
    }
    const startupMs = performance.now() - startupStart;
    const reviewStart = performance.now();

    let proposal: {
      state: "awaiting_review";
      attempt: number;
      snapshotDigest: string;
      blocked: boolean;
      resumed: boolean;
    };
    let obligation: ObligationRecord | undefined;
    if (options.resume) {
      const milestone = kernel.store.getMilestone(options.runId, options.milestoneId);
      if (
        !milestone ||
        milestone.state !== "awaiting_review" ||
        !milestone.snapshotDigest
      ) {
        throw new Error(
          `resume requires a durable ${options.runId}/${options.milestoneId} milestone in awaiting_review state`,
        );
      }
      await kernel.retryDispatch(options.runId, options.milestoneId);
      obligation = kernel.store
        .listObligations({
          runId: options.runId,
          milestoneId: options.milestoneId,
        })
        .find(
          (item) =>
            item.attempt === milestone.attempt &&
            item.snapshotDigest === milestone.snapshotDigest &&
            !!item.taskId,
        );
      proposal = {
        state: "awaiting_review",
        attempt: milestone.attempt,
        snapshotDigest: milestone.snapshotDigest,
        blocked: true,
        resumed: true,
      };
    } else {
      const created = await kernel.proposeMilestone({
        runId: options.runId,
        milestoneId: options.milestoneId,
        sourceDir: options.source,
        context: { demo: "authenticated-peer-review" },
      });
      if (created.state !== "awaiting_review") {
        throw new Error(`expected awaiting_review, got ${created.state}`);
      }
      obligation = created.obligations.find((item) => item.taskId);
      proposal = {
        state: "awaiting_review",
        attempt: created.attempt,
        snapshotDigest: created.snapshotDigest,
        blocked: created.blocked,
        resumed: false,
      };
    }
    if (!obligation?.taskId) throw new Error("proposal produced no dispatched review task");
    const signed = await peer.waitForResult(obligation.taskId, { timeoutMs: 20_000 });
    await writeFile(
      join(options.stateDir, "signed-review.json"),
      `${JSON.stringify(signed, null, 2)}\n`,
      { mode: 0o600 },
    );
    const submission = await kernel.submitReview(signed);
    const reviewMs = performance.now() - reviewStart;
    const advanced = await kernel.advance(options.runId, options.milestoneId);
    if (options.crashAfterAdvance) {
      // Experimental crash injection: the advance above is durable; the process
      // dies before the veto probe and evidence write so a restart/executor must
      // recover from committed state alone.
      process.kill(process.pid, "SIGKILL");
    }

    const veto = await kernel.executeTool({
      runId: options.runId,
      action: {
        actionId: `veto_${options.milestoneId}`,
        kind: "shell",
        payload: { command: "rm -rf /" },
      },
    });
    if (veto.status !== "denied") {
      throw new Error("reference Pi adapter did not veto the destructive command");
    }

    const events = kernel.events(options.runId);
    const resources = process.resourceUsage();
    return {
      scenario: "two-kernel authenticated review (single worker process)",
      physicalMachinesClaimed: false,
      environment: environment(),
      worker: {
        ...publicIdentity(options.workerIdentity),
        endpoint: listening.endpoint,
      },
      reviewer: { kernelId: options.reviewerId, endpoint: options.reviewerEndpoint },
      proposal: {
        state: proposal.state,
        attempt: proposal.attempt,
        snapshotDigest: proposal.snapshotDigest,
        blocked: proposal.blocked,
        resumed: proposal.resumed,
        taskId: obligation.taskId,
      },
      review: summarizeReview(signed),
      submission,
      advance: advanced,
      veto,
      effectEventCount: events.filter((event) => event.type === "tool.effect").length,
      eventTypes: events.map((event) => event.type),
      measurements: {
        workerStartupMs: startupMs,
        reviewElapsedMs: reviewMs,
        policyDecisions: events.filter((event) => event.type === "policy.decision").map((event) => ({
          extensionId: event.data.extensionId,
          elapsedMs: event.data.elapsedMs,
        })),
        processPeakRssKiB: resources.maxRSS,
        processCpuUserMs: resources.userCPUTime / 1000,
        processCpuSystemMs: resources.systemCPUTime / 1000,
      },
      observations: sink.stats(),
      policyManifest: {
        id: REVIEW_POLICY_MANIFEST.id,
        classification: REVIEW_POLICY_MANIFEST.classification,
      },
    };
  } finally {
    await peer?.close();
    await kernel?.close();
    certs.close();
    await sink.close();
  }
}

function summarizeReview(signed: SignedReviewResult) {
  return {
    reviewId: signed.payload.reviewId,
    taskId: signed.payload.taskId,
    verdict: signed.payload.verdict,
    runId: signed.payload.runId,
    milestoneId: signed.payload.milestoneId,
    snapshotDigest: signed.payload.snapshotDigest,
    attempt: signed.payload.attempt,
    reviewer: signed.payload.reviewer,
    signature: {
      alg: signed.signature.alg,
      kid: signed.signature.kid,
    },
  };
}

async function writeEvidence(dir: string, result: unknown): Promise<void> {
  await mkdir(dir, { recursive: true });
  await writeFile(
    join(dir, "evidence.json"),
    `${JSON.stringify(result, null, 2)}\n`,
    { mode: 0o600 },
  );
}

async function demoCommand(flags: Flags): Promise<void> {
  if (flags.help) {
    console.log(
      "demo [--state-dir DIR] [--source DIR] [--keep]  (always labels itself local/loopback)",
    );
    return;
  }
  const stateDir = flags["state-dir"]
    ? resolve(flags["state-dir"])
    : await mkdtemp(join(tmpdir(), "self-kernel-demo-"));
  await mkdir(stateDir, { recursive: true });
  const reviewerDir = join(stateDir, "reviewer");
  const workerDir = join(stateDir, "worker");
  const reviewerIdentity = await loadOrCreateIdentity({
    dir: join(reviewerDir, "identity"),
    kernelId: "reviewer-1",
    roles: ["reviewer"],
  });
  const workerIdentity = await loadOrCreateIdentity({
    dir: join(workerDir, "identity"),
    kernelId: "worker-1",
    roles: ["worker"],
  });
  const reviewerStore = Store.open(join(reviewerDir, "peers.db"));
  const reviewerCerts = new PeerCertificateStore(join(reviewerDir, "peer-certs.db"));
  const reviewerRegistry = new PeerRegistry(reviewerStore, reviewerCerts);
  reviewerRegistry.pair({
    peerId: "worker-1",
    certPem: workerIdentity.certPem,
    roles: ["worker"],
  });
  const reviewer = new A2AReviewerService({
    identity: reviewerIdentity,
    registry: reviewerRegistry,
    certStore: reviewerCerts,
    stateDir: reviewerDir,
  });
  let reviewerHandle: ReviewerServiceHandle | undefined;
  let result: Awaited<ReturnType<typeof runWorker>> | undefined;
  try {
    reviewerHandle = await reviewer.start();
    // Start the worker once to obtain its dynamically assigned local endpoint,
    // then pair that exact endpoint on the reviewer side. This remains loopback
    // evidence, not a physical two-machine claim.
    const source = flags.source
      ? await ensureSource(flags.source, false)
      : await ensureSource(join(stateDir, "source"), true);
    result = await runWorker({
      stateDir: workerDir,
      kernelId: "worker-1",
      reviewerId: "reviewer-1",
      workerIdentity,
      source,
      reviewerCert: reviewerIdentity.certPem,
      reviewerEndpoint: reviewerHandle.endpoint,
      listenHost: "127.0.0.1",
      listenPort: 0,
      advertiseHost: "127.0.0.1",
      runId: `run_${Date.now()}`,
      milestoneId: "demo",
    });
    await writeEvidence(stateDir, {
      ...result,
      runDirName: basename(stateDir),
      reviewer: {
        ...result.reviewer,
        endpoint: reviewerHandle.endpoint,
        identity: publicIdentity(reviewerIdentity),
      },
    });
    console.log(
      JSON.stringify(
        {
          ...result,
          runDirName: basename(stateDir),
          evidenceFile: "evidence.json",
          localOnly: true,
        },
        null,
        2,
      ),
    );
  } finally {
    await reviewerHandle?.close();
    reviewerCerts.close();
    reviewerStore.close();
  }
}

async function checkReviewCommand(flags: Flags): Promise<void> {
  if (flags.help) {
    console.log(
      "check-review --state-dir DIR --signed-review FILE [--expect-code CODE] [--source DIR] [--run-id ID] [--milestone ID] [--pair-self-reviewer]",
    );
    return;
  }
  const stateDir = resolve(value(flags, "state-dir"));
  const signedPath = resolve(value(flags, "signed-review"));
  const signedValue: unknown = JSON.parse(await readFile(signedPath, "utf8"));
  if (!isSignedReviewResult(signedValue)) {
    throw new Error("signed review fixture is malformed");
  }
  const identity = await loadOrCreateIdentity({
    dir: join(stateDir, "identity"),
    kernelId: flags["kernel-id"] ?? "worker-1",
    roles: ["worker"],
  });
  const kernelId = identity.kernelId;
  let peer!: A2APeerService;
  const kernel = Kernel.open({
    kernelId,
    stateDir: join(stateDir, "kernel"),
    workerSpiffeId: identity.spiffeId,
    review: {
      async requestReview() {
        throw new KernelError("E_NOT_ACTIVE", "negative-check profile does not dispatch");
      },
      verifyResult: (signed) => peer.verifyResult(signed),
    },
    capabilityPolicy: (request) =>
      request.capability === "artifact.read" && request.scope === "current-run",
  });
  const certs = new PeerCertificateStore(join(stateDir, "peer-certs.db"));
  const registry = new PeerRegistry(kernel.store, certs);
  peer = new A2APeerService({
    identity,
    registry,
    certStore: certs,
    artifacts: kernel.artifacts,
    store: kernel.store,
  });

  try {
    if (flags["pair-self-reviewer"] === "true") {
      registry.pair({
        peerId: identity.kernelId,
        certPem: identity.certPem,
        roles: ["reviewer", "worker"],
      });
    }

    let edit:
      | { attempt: number; snapshotDigest: string; state: string }
      | undefined;
    if (flags.source) {
      const runId = value(flags, "run-id");
      const milestoneId = value(flags, "milestone");
      kernel.createRun({
        runId,
        workerKernelId: kernelId,
        workerIdentity: identity.spiffeId,
        roles: ["worker"],
      });
      kernel.registerModule(
        createReviewPolicyModule({ evidence: ["snapshot-digest", "test-trace"] }),
      );
      await kernel.activateAll("run.start");
      const proposal = await kernel.recordEdit({
        runId,
        milestoneId,
        sourceDir: resolve(flags.source),
      });
      edit = {
        attempt: proposal.attempt,
        snapshotDigest: proposal.snapshotDigest,
        state: proposal.state,
      };
    }

    const expectedCode = flags["expect-code"];
    try {
      const result = await kernel.submitReview(signedValue);
      if (expectedCode) {
        throw new Error(
          `review unexpectedly accepted; expected ${expectedCode}, got state ${result.state}`,
        );
      }
      console.log(JSON.stringify({ accepted: true, result, edit }, null, 2));
    } catch (error) {
      const code = error instanceof KernelError ? error.code : "E_PROTOCOL";
      const output = {
        accepted: false,
        code,
        message: error instanceof Error ? error.message : String(error),
        expectedCode: expectedCode ?? null,
        edit,
      };
      if (expectedCode && code !== expectedCode) throw error;
      console.log(JSON.stringify(output, null, 2));
      if (!expectedCode) throw error;
    }
  } finally {
    await peer.close();
    await kernel.close();
    certs.close();
  }
}

function help(): void {
  console.log(`Experimental reference kernel CLI

Commands:
  demo       Run the two-kernel loopback review demo (default)
  identity   Create/reuse a kernel identity and print its public certificate path
  reviewer   Start an authenticated reviewer endpoint on one machine
  worker       Run one authenticated worker/review transition on the other machine
  check-review Re-submit a signed fixture and optionally assert an error code/stale edit

Run <command> --help for options. Peer endpoints must be paired explicitly;
discovery is never trust. Native modules are not sandboxed.`);
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.command === "help" || parsed.command === "--help") {
    help();
    return;
  }
  switch (parsed.command) {
    case "demo":
      await demoCommand(parsed.flags);
      break;
    case "identity":
      await identityCommand(parsed.flags);
      break;
    case "reviewer":
      await reviewerCommand(parsed.flags);
      break;
    case "worker":
      await workerCommand(parsed.flags);
      break;
    case "check-review":
      await checkReviewCommand(parsed.flags);
      break;
    default:
      throw new Error(`unknown command ${parsed.command}. Run --help.`);
  }
}

await main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.stack ?? error.message : error);
  process.exitCode = 1;
});
