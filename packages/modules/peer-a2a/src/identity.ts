import {
  createHash,
  createPrivateKey,
  createPublicKey,
  X509Certificate,
  type webcrypto,
} from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { CompactSign, compactVerify, importPKCS8, importSPKI } from "jose";
import {
  canonicalJson,
  isReviewResultPayload,
  isSignedReviewResult,
  type ReviewResultPayload,
  type SignedReviewResult,
} from "@self/contracts";

x509.cryptoProvider.set(globalThis.crypto);

const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as const;

export interface KernelIdentity {
  kernelId: string;
  trustDomain: string;
  spiffeId: string;
  roles: string[];
  keyPem: string;
  certPem: string;
  publicKeyPem: string;
  /** Lowercase SHA-256 of the DER certificate. Used as the JWS `kid`. */
  fingerprint: string;
}

export interface IdentityOptions {
  dir: string;
  kernelId: string;
  trustDomain?: string;
  roles: string[];
  /** Validity in days. Short-lived credentials are the SPIFFE pattern. */
  validityDays?: number;
  /** Additional TLS DNS SANs, for an explicitly paired physical-machine endpoint. */
  dnsNames?: string[];
  /** Additional TLS IP SANs, for an explicitly paired physical-machine endpoint. */
  ipAddresses?: string[];
}

export async function loadOrCreateIdentity(
  options: IdentityOptions,
): Promise<KernelIdentity> {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(options.kernelId)) {
    throw new Error("kernelId must be 1-128 safe identifier characters");
  }
  const trustDomain = options.trustDomain ?? "self.local";
  if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(trustDomain)) {
    throw new Error("trustDomain must be a safe SPIFFE trust domain");
  }
  if (
    options.roles.length === 0 ||
    options.roles.some((role) => role.length === 0 || !/^[A-Za-z0-9._-]+$/.test(role))
  ) {
    throw new Error("identity roles must be non-empty safe identifiers");
  }
  const dir = options.dir;
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "cert.pem");
  const metaPath = join(dir, "identity.json");

  await mkdir(dir, { recursive: true, mode: 0o700 });

  const existing = await Promise.allSettled([
    readFile(keyPath, "utf8"),
    readFile(certPath, "utf8"),
    readFile(metaPath, "utf8"),
  ]);
  const allMissing = existing.every(
    (result) =>
      result.status === "rejected" &&
      (result.reason as NodeJS.ErrnoException | undefined)?.code === "ENOENT",
  );
  if (!allMissing) {
    if (!existing.every((result) => result.status === "fulfilled")) {
      throw new Error(`identity directory ${dir} is incomplete; refusing implicit key replacement`);
    }
    const keyResult = existing[0];
    const certResult = existing[1];
    const metaResult = existing[2];
    if (
      keyResult.status !== "fulfilled" ||
      certResult.status !== "fulfilled" ||
      metaResult.status !== "fulfilled"
    ) {
      throw new Error("identity read failed unexpectedly");
    }
    const meta = JSON.parse(metaResult.value) as {
      kernelId?: string;
      trustDomain?: string;
      roles?: string[];
    };
    const storedTrustDomain = meta.trustDomain ?? trustDomain;
    if (meta.kernelId && meta.kernelId !== options.kernelId) {
      throw new Error(
        `identity directory belongs to ${meta.kernelId}, not ${options.kernelId}`,
      );
    }
    if (storedTrustDomain !== trustDomain) {
      throw new Error(
        `identity directory belongs to trust domain ${storedTrustDomain}, not ${trustDomain}`,
      );
    }
    const identity = buildIdentity(
      options.kernelId,
      storedTrustDomain,
      meta.roles ?? options.roles,
      keyResult.value,
      certResult.value,
    );
    if (identity.spiffeId !== `spiffe://${trustDomain}/kernel/${options.kernelId}`) {
      throw new Error("stored certificate SPIFFE identity does not match requested kernel");
    }
    return identity;
  }

  const keys = (await crypto.subtle.generateKey(ALG, true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  const serial = Buffer.from(
    crypto.getRandomValues(new Uint8Array(16)),
  ).toString("hex");
  const spiffeId = `spiffe://${trustDomain}/kernel/${options.kernelId}`;
  const days = options.validityDays ?? 30;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: serial,
    name: `CN=${options.kernelId}, O=${trustDomain}`,
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + days * 86_400_000),
    signingAlgorithm: ALG,
    keys,
    extensions: [
      new x509.BasicConstraintsExtension(true, 0, true),
      new x509.KeyUsagesExtension(
        x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyCertSign,
        true,
      ),
      new x509.ExtendedKeyUsageExtension(
        ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"],
        false,
      ),
      new x509.SubjectAlternativeNameExtension(
        [
          { type: "url", value: spiffeId },
          { type: "dns", value: "localhost" },
          ...[...(options.dnsNames ?? [])]
            .filter((name) => name.length > 0 && name !== "localhost")
            .map((name) => ({ type: "dns" as const, value: name })),
          { type: "ip", value: "127.0.0.1" },
          ...[...(options.ipAddresses ?? [])]
            .filter((address) => address.length > 0 && address !== "127.0.0.1")
            .map((address) => ({ type: "ip" as const, value: address })),
        ],
        false,
      ),
    ],
  });

  const certPem = cert.toString("pem");
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", keys.privateKey);
  const keyPem = derToPem("PRIVATE KEY", new Uint8Array(pkcs8));
  await writeFile(keyPath, keyPem, { mode: 0o600 });
  await writeFile(certPath, certPem, { mode: 0o644 });
  await writeFile(
    metaPath,
    JSON.stringify(
      {
        kernelId: options.kernelId,
        trustDomain,
        roles: options.roles,
        spiffeId,
        dnsNames: options.dnsNames ?? [],
        ipAddresses: options.ipAddresses ?? [],
        createdAt: new Date().toISOString(),
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );

  return buildIdentity(options.kernelId, trustDomain, options.roles, keyPem, certPem);
}

function buildIdentity(
  kernelId: string,
  trustDomain: string,
  roles: string[],
  keyPem: string,
  certPem: string,
): KernelIdentity {
  const parsed = new X509Certificate(certPem);
  if (!certificateIsValid(certPem)) {
    throw new Error(`certificate for ${kernelId} is expired or not yet valid`);
  }
  const privateKey = createPrivateKey(keyPem);
  const publicFromPrivate = createPublicKey(privateKey)
    .export({ type: "spki", format: "pem" })
    .toString();
  const publicFromCertificate = parsed.publicKey
    .export({ type: "spki", format: "pem" })
    .toString();
  if (publicFromPrivate !== publicFromCertificate) {
    throw new Error(`private key does not match certificate for ${kernelId}`);
  }
  const spiffeId = parseSpiffeId(certPem);
  if (!spiffeId) {
    throw new Error(`certificate for ${kernelId} has no SPIFFE URI SAN`);
  }
  return {
    kernelId,
    trustDomain,
    spiffeId,
    roles,
    keyPem,
    certPem,
    publicKeyPem: parsed.publicKey.export({ type: "spki", format: "pem" }).toString(),
    fingerprint: createHash("sha256").update(parsed.raw).digest("hex"),
  };
}

export function certificateFingerprint(certPem: string): string {
  return createHash("sha256")
    .update(new X509Certificate(certPem).raw)
    .digest("hex");
}

export function parseSpiffeId(certPem: string): string | undefined {
  const parsed = new X509Certificate(certPem);
  const match = /URI:([^,\s]+)/.exec(parsed.subjectAltName ?? "");
  return match?.[1];
}

export function certificateIsValid(certPem: string, at = new Date()): boolean {
  const parsed = new X509Certificate(certPem);
  return new Date(parsed.validFrom) <= at && new Date(parsed.validTo) >= at;
}

/** Sign the canonical JSON of the review payload with ES256. */
export async function signReview(
  identity: KernelIdentity,
  payload: ReviewResultPayload,
): Promise<SignedReviewResult> {
  if (!isReviewResultPayload(payload)) {
    throw new Error("cannot sign malformed review payload");
  }
  const key = await importPKCS8(identity.keyPem, "ES256");
  const jws = await new CompactSign(
    new TextEncoder().encode(canonicalJson(payload)),
  )
    .setProtectedHeader({ alg: "ES256", kid: identity.fingerprint })
    .sign(key);
  return {
    payload,
    signature: { alg: "ES256", kid: identity.fingerprint, jws },
  };
}

/**
 * Verify a signed result against a pinned peer certificate. The signature is
 * checked over the canonical payload; a mutated payload fails even if the JWS
 * itself is intact.
 */
export async function verifyReviewSignature(
  publicKeyPem: string,
  signed: SignedReviewResult,
): Promise<ReviewResultPayload> {
  if (!isSignedReviewResult(signed)) {
    throw new Error("malformed signed review result");
  }
  if (signed.signature.alg !== "ES256") {
    throw new Error(`unsupported signature algorithm ${signed.signature.alg}`);
  }
  const key = await importSPKI(publicKeyPem, "ES256");
  const verified = await compactVerify(signed.signature.jws, key);
  if (
    verified.protectedHeader.alg !== signed.signature.alg ||
    verified.protectedHeader.kid !== signed.signature.kid
  ) {
    throw new Error("JWS protected header does not match signature metadata");
  }
  const signedText = new TextDecoder().decode(verified.payload);
  if (signedText !== canonicalJson(signed.payload)) {
    throw new Error("signature payload does not match the canonical review result");
  }
  return signed.payload;
}

function derToPem(label: string, der: Uint8Array): string {
  const base64 = Buffer.from(der).toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${base64.join("\n")}\n-----END ${label}-----\n`;
}
