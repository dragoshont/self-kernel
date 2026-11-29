import { createHash, randomBytes, type webcrypto } from "node:crypto";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { CompactSign, compactVerify, importSPKI } from "jose";
import {
  canonicalJson,
  type ExtensionManifest,
  type PolicyDecision,
  type ReviewResultPayload,
  type ReviewTaskAck,
  type ReviewTaskRequest,
  type SignedReviewResult,
} from "@self/contracts";
import {
  Kernel,
  KernelError,
  systemClock,
  type CallContext,
  type Clock,
  type KernelModule,
  type KernelOptions,
  type ModuleInitContext,
  type ObservationSink,
  type ReviewPort,
  type Store,
  type VerifiedReview,
} from "@self/kernel";

export interface TestReviewer {
  peerId: string;
  spiffeId: string;
  roles: string[];
  privateKey: webcrypto.CryptoKey;
  publicKeyPem: string;
  fingerprint: string;
}

/**
 * In-memory review port for gate tests. It uses real ES256 signatures so the
 * verification path is exercised, but it does not use TLS.
 */
export class FakeReviewPort implements ReviewPort {
  readonly reviewers = new Map<string, TestReviewer>();
  readonly requests: ReviewTaskRequest[] = [];
  private readonly store: Store;
  private readonly clock: Clock;
  private defaultReviewer?: string;

  constructor(store: Store, clock: Clock = systemClock) {
    this.store = store;
    this.clock = clock;
  }

  async addReviewer(input: {
    peerId: string;
    spiffeId?: string;
    roles?: string[];
  }): Promise<TestReviewer> {
    const keys = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as webcrypto.CryptoKeyPair;
    const publicKeyPem = Buffer.from(
      await crypto.subtle.exportKey("spki", keys.publicKey),
    ).toString("base64");
    const fingerprint = createHash("sha256")
      .update(randomBytes(32))
      .digest("hex");
    const reviewer: TestReviewer = {
      peerId: input.peerId,
      spiffeId: input.spiffeId ?? `spiffe://self.local/kernel/${input.peerId}`,
      roles: input.roles ?? ["reviewer"],
      privateKey: keys.privateKey,
      publicKeyPem: pem("PUBLIC KEY", publicKeyPem),
      fingerprint,
    };
    this.reviewers.set(input.peerId, reviewer);
    this.defaultReviewer ??= input.peerId;
    this.store.upsertPeer({
      peerId: reviewer.peerId,
      spiffeId: reviewer.spiffeId,
      fingerprint: reviewer.fingerprint,
      roles: reviewer.roles,
      trustDomain: "self.local",
      pairedAt: this.clock.nowIso(),
    });
    return reviewer;
  }

  async requestReview(request: ReviewTaskRequest): Promise<ReviewTaskAck> {
    this.requests.push(request);
    const reviewer = this.reviewer();
    return {
      taskId: request.taskId,
      accepted: true,
      reviewer: {
        kernelId: reviewer.peerId,
        spiffeId: reviewer.spiffeId,
        role: "reviewer",
      },
    };
  }

  async sign(
    request: {
      taskId: string;
      runId: string;
      milestoneId: string;
      snapshotDigest: string;
      attempt: number;
    },
    options: {
      reviewerId?: string;
      verdict?: "approve" | "reject";
      issuedAt?: string;
      expiresAt?: string;
      reviewId?: string;
    } = {},
  ): Promise<SignedReviewResult> {
    const reviewer = options.reviewerId
      ? this.reviewers.get(options.reviewerId)
      : this.reviewer();
    if (!reviewer) throw new Error(`unknown reviewer ${options.reviewerId}`);
    const payload: ReviewResultPayload = {
      reviewId: options.reviewId ?? `rev_${randomBytes(8).toString("hex")}`,
      taskId: request.taskId,
      runId: request.runId,
      milestoneId: request.milestoneId,
      snapshotDigest: request.snapshotDigest,
      attempt: request.attempt,
      reviewer: {
        kernelId: reviewer.peerId,
        spiffeId: reviewer.spiffeId,
        role: "reviewer",
      },
      verdict: options.verdict ?? "approve",
      findings: [],
      evidence: [{ label: "snapshot-digest", digest: request.snapshotDigest }],
      issuedAt: options.issuedAt ?? this.clock.nowIso(),
      expiresAt:
        options.expiresAt ??
        new Date(Date.now() + 10 * 60_000).toISOString(),
    };
    const jws = await new CompactSign(
      new TextEncoder().encode(canonicalJson(payload)),
    )
      .setProtectedHeader({ alg: "ES256", kid: reviewer.fingerprint })
      .sign(reviewer.privateKey);
    return {
      payload,
      signature: { alg: "ES256", kid: reviewer.fingerprint, jws },
    };
  }

  async verifyResult(signed: SignedReviewResult): Promise<VerifiedReview> {
    const reviewer = this.reviewers.get(signed.payload.reviewer.kernelId);
    if (!reviewer) {
      throw new KernelError("E_UNAUTHORIZED_PEER", "unknown reviewer");
    }
    if (signed.signature.kid !== reviewer.fingerprint) {
      throw new KernelError("E_INVALID_RESULT", "kid mismatch");
    }
    const key = await importSPKI(reviewer.publicKeyPem, "ES256");
    const verified = await compactVerify(signed.signature.jws, key);
    if (
      new TextDecoder().decode(verified.payload) !==
      canonicalJson(signed.payload)
    ) {
      throw new KernelError("E_INVALID_RESULT", "payload changed after signing");
    }
    const peer = this.store.getPeer(reviewer.peerId);
    if (!peer) throw new KernelError("E_UNAUTHORIZED_PEER", "reviewer is not paired");
    return { payload: signed.payload, reviewer: peer };
  }

  private reviewer(): TestReviewer {
    if (!this.defaultReviewer) throw new Error("no reviewer configured");
    const reviewer = this.reviewers.get(this.defaultReviewer);
    if (!reviewer) throw new Error("default reviewer missing");
    return reviewer;
  }
}

export function policyManifest(
  id: string,
  overrides: Partial<ExtensionManifest> = {},
): ExtensionManifest {
  return {
    manifestVersion: "0.1",
    id,
    version: "0.1.0",
    classification: "authorization",
    priority: 100,
    contract: {
      api: "self.kernel",
      range: ">=0.1.0 <0.2.0",
      profile: "milestone-policy.v1",
    },
    runtime: { kind: "in-process", trustClass: "trusted-native" },
    provides: ["policy.evaluate.v1"],
    requires: [],
    permissions: { required: [], optional: [] },
    lifecycle: { activateOn: ["run.start", "milestone.propose"], reloadDuringRun: false },
    failure: { crash: "deny", decisionTimeout: "deny" },
    limits: { decisionTimeoutMs: 500, maxConcurrentDecisions: 4 },
    provenance: {
      license: "UNSPECIFIED",
      sourceRevision: "test",
      artifactDigest: "sha256:test",
    },
    ...overrides,
  };
}

export function policyModule(
  id: string,
  handler: (payload: unknown, call: CallContext) => Promise<PolicyDecision>,
  overrides: Partial<ExtensionManifest> = {},
): KernelModule {
  const manifest = policyManifest(id, overrides);
  return {
    manifest,
    async init(_context: ModuleInitContext): Promise<void> {},
    async handle(interfaceId: string, payload: unknown, call: CallContext) {
      if (interfaceId !== "policy.evaluate.v1") {
        throw new KernelError("E_UNSUPPORTED_SEMANTICS", interfaceId);
      }
      return handler(payload, call);
    },
    async shutdown(): Promise<void> {},
  };
}

export async function tempDir(prefix: string): Promise<string> {
  return mkdtemp(join(tmpdir(), `${prefix}-`));
}

export async function makeArtifacts(
  dir: string,
  files: Record<string, string>,
): Promise<string> {
  const root = join(dir, `artifacts-${randomBytes(4).toString("hex")}`);
  for (const [path, content] of Object.entries(files)) {
    const target = join(root, path);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, content);
  }
  return root;
}

export interface TestKernel {
  kernel: Kernel;
  dir: string;
  review: FakeReviewPort;
  runId: string;
}

export async function createTestKernel(options: {
  kernelId?: string;
  modules?: KernelModule[];
  reviewer?: boolean;
  workerKernelId?: string;
  runId?: string;
  observations?: ObservationSink;
  toolExecutor?: KernelOptions["toolExecutor"];
  capabilityPolicy?: KernelOptions["capabilityPolicy"];
} = {}): Promise<TestKernel> {
  const dir = await tempDir("self-kernel");
  const kernelId = options.kernelId ?? "worker-1";
  const runId = options.runId ?? "run-1";
  let review!: FakeReviewPort;
  const kernel = Kernel.open({
    kernelId,
    stateDir: dir,
    review: {
      requestReview: (request) => review.requestReview(request),
      verifyResult: (signed) => review.verifyResult(signed),
    },
    workerSpiffeId: `spiffe://self.local/kernel/${kernelId}`,
    reviewerIds: ["reviewer-1"],
    observations: options.observations,
    toolExecutor: options.toolExecutor,
    // Test host policy is explicit. Production Kernel defaults to deny-all.
    capabilityPolicy: options.capabilityPolicy ?? (() => true),
  });
  review = new FakeReviewPort(kernel.store);
  if (options.reviewer !== false) {
    await review.addReviewer({ peerId: "reviewer-1" });
  }
  kernel.createRun({
    runId,
    workerKernelId: options.workerKernelId ?? kernelId,
    workerIdentity: "worker",
    roles: ["worker"],
  });
  for (const module of options.modules ?? []) kernel.registerModule(module);
  await kernel.activateAll("run.start");
  return { kernel, dir, review, runId };
}

export function pem(label: string, base64: string): string {
  const lines = base64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}
