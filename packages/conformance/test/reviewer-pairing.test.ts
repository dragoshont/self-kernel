import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { KernelError as ContractError } from "@self/contracts";
import { Kernel, KernelError, type ReviewerPairing } from "@self/kernel";
import { ephemeralReviewer } from "../../../scripts/independent-host/fixtures.js";
import { freshFixtureDirectory, removeFixtureDirectory } from "../../../scripts/independent-host/temporary-state.js";

const directories: string[] = [];
const opened: Kernel[] = [];

async function open(): Promise<Kernel> {
  const directory = await freshFixtureDirectory();
  directories.push(directory);
  return openAt(directory);
}

function openAt(directory: string): Kernel {
  const kernel = Kernel.open({ kernelId: "worker", stateDir: join(directory, "kernel") });
  opened.push(kernel);
  return kernel;
}

function pin(): ReviewerPairing {
  const identity = ephemeralReviewer().identity;
  return { peerId: identity.kernelId, spiffeId: identity.spiffeId, fingerprint: identity.keyId,
    roles: identity.roles, trustDomain: identity.trustDomain };
}

afterEach(async () => {
  for (const kernel of opened.splice(0)) await kernel.close();
  for (const directory of directories.splice(0)) await removeFixtureDirectory(directory);
});

describe("public reviewer pairing", () => {
  it("shares error identity between the contracts and kernel entry points", () => {
    const error = new ContractError("E_DENIED", "fixture");
    expect(error).toBeInstanceOf(KernelError);
    expect(KernelError).toBe(ContractError);
  });

  it("persists an explicit pin and makes identical initialization idempotent across restart", async () => {
    const kernel = await open();
    const reviewer = pin();
    kernel.pairReviewer(reviewer);
    kernel.pairReviewer(reviewer);
    expect(kernel.store.getPeer(reviewer.peerId)).toMatchObject(reviewer);
    await kernel.close();
    const reopened = openAt(directories[0]!);
    reopened.pairReviewer(reviewer);
    expect(reopened.store.getPeer(reviewer.peerId)).toMatchObject(reviewer);
    expect(reopened.store.listPeers()).toHaveLength(1);
  });

  it("rejects malformed, sparse, non-reviewer, identity-mismatched and colliding pins", async () => {
    const kernel = await open();
    const reviewer = pin();
    const malformed = [
      { ...reviewer, peerId: ".", spiffeId: `spiffe://${reviewer.trustDomain}/kernel/.` },
      { ...reviewer, peerId: "..", spiffeId: `spiffe://${reviewer.trustDomain}/kernel/..` },
      { ...reviewer, fingerprint: "not-a-sha256" },
      { ...reviewer, trustDomain: "independent..test", spiffeId: "spiffe://independent..test/kernel/fixture-reviewer" },
      { ...reviewer, spiffeId: "spiffe://elsewhere.test/kernel/fixture-reviewer" },
      { ...reviewer, roles: ["worker"] },
      { ...reviewer, roles: ["reviewer", "reviewer"] },
      { ...reviewer, roles: Array(1) },
    ];
    for (const entry of malformed) expect(() => kernel.pairReviewer(entry)).toThrowError(KernelError);
    expect(kernel.store.listPeers()).toEqual([]);
    kernel.pairReviewer(reviewer);
    expect(() => kernel.pairReviewer({ ...reviewer, fingerprint: "f".repeat(64) })).toThrowError(/paired differently/);
    expect(() => kernel.pairReviewer({ ...reviewer, roles: ["reviewer", "worker"] })).toThrowError(/paired differently/);
    expect(() => kernel.pairReviewer({ ...reviewer, peerId: "other", spiffeId: `spiffe://${reviewer.trustDomain}/kernel/other` }))
      .toThrowError(/fingerprint is already paired/);
    expect(kernel.store.listPeers()).toHaveLength(1);
  });

  it("refuses to administratively revoke a non-reviewer peer", async () => {
    const kernel = await open();
    kernel.store.upsertPeer({ peerId: "worker-peer", spiffeId: "spiffe://self.local/kernel/worker-peer",
      fingerprint: "1".repeat(64), roles: ["worker"], trustDomain: "self.local", pairedAt: "2026-12-02T00:00:00.000Z" });
    expect(() => kernel.revokeReviewer("worker-peer")).toThrowError(/not actively paired/);
    expect(kernel.store.getPeer("worker-peer")?.revokedAt).toBeUndefined();
  });

  it("keeps revocation durable and never silently re-pairs the old identity", async () => {
    const kernel = await open();
    const reviewer = pin();
    kernel.pairReviewer(reviewer);
    kernel.revokeReviewer(reviewer.peerId);
    expect(() => kernel.pairReviewer(reviewer)).toThrowError(/revoked reviewer fingerprints/);
    expect(() => kernel.revokeReviewer(reviewer.peerId)).toThrowError(KernelError);
    await kernel.close();
    const reopened = openAt(directories[0]!);
    expect(() => reopened.pairReviewer(reviewer)).toThrowError(/revoked reviewer fingerprints/);
    expect(() => reopened.pairReviewer({ ...reviewer, peerId: "replacement", spiffeId: `spiffe://${reviewer.trustDomain}/kernel/replacement` }))
      .toThrowError(/revoked reviewer fingerprints/);
    expect(reopened.store.getPeer(reviewer.peerId)?.revokedAt).toBeTruthy();
  });
});
