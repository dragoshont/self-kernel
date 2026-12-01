import { createPublicKey, verify as verifySignature, type KeyObject } from "node:crypto";
import {
  canonicalJson,
  isReviewResultPayload,
  isSignedReviewResult,
  sha256Hex,
  type RpcErrorCode,
  type SignedReviewResult,
} from "@self/contracts";

/** Local errors deliberately do not inherit from, import or test KernelError. */
export class PublisherError extends Error {
  readonly code: RpcErrorCode;

  constructor(code: RpcErrorCode, message: string) {
    super(message);
    this.name = "PublisherError";
    this.code = code;
  }
}

/**
 * Native callers must supply a JSON data tree, including DENSE arrays at every
 * depth. Canonicalization may omit optional undefined OBJECT fields, as the
 * public canonicalJson contract specifies, but must not silently turn holes
 * into nulls or invoke accessors/custom object coercions. Validate and consume
 * the returned canonical copy, never the pre-serialization native object.
 */
export function canonicalJsonCopy<T>(value: T): T {
  const ancestors = new Set<object>();
  const inspect = (entry: unknown): void => {
    if (entry === null || typeof entry === "string" || typeof entry === "boolean") return;
    if (typeof entry === "number" && Number.isFinite(entry)) return;
    if (!entry || typeof entry !== "object" || ancestors.has(entry)) throw new Error("not a JSON data tree");
    if (!Array.isArray(entry) && ![Object.prototype, null].includes(Object.getPrototypeOf(entry))) throw new Error("not a JSON object");
    if (Object.getOwnPropertySymbols(entry).length) throw new Error("JSON has no symbol keys");
    ancestors.add(entry);
    try {
      if (Array.isArray(entry)) {
        for (let index = 0; index < entry.length; index++) {
          const item = Object.getOwnPropertyDescriptor(entry, index);
          if (!item || !("value" in item)) throw new Error("sparse/accessor JSON array");
          inspect(item.value);
        }
        if (Object.keys(entry).some((key) => !/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= entry.length)) {
          throw new Error("JSON arrays have no named properties");
        }
      } else {
        for (const key of Object.keys(entry)) {
          const item = Object.getOwnPropertyDescriptor(entry, key)!;
          if (!("value" in item)) throw new Error("JSON data cannot contain accessors");
          if (item.value !== undefined) inspect(item.value);
        }
      }
    } finally { ancestors.delete(entry); }
  };
  try {
    inspect(value);
    return JSON.parse(canonicalJson(value)) as T;
  } catch {
    throw new PublisherError("E_INVALID_RESULT", "expected canonical JSON data with dense arrays at every depth");
  }
}

export interface ReviewerIdentity {
  kernelId: string;
  spiffeId: string;
  roles: string[];
  trustDomain: string;
  keyId: string;
}

/**
 * Trusted host seam, not an extension service. verify() must authenticate the
 * exact canonical payload against a CURRENT local pin. current() permits the
 * publisher to recheck revocation/roles at commit. Neither method authorizes a
 * task, evidence, attempt or effect: those checks belong to the publisher.
 */
export interface ReviewVerifier {
  verify(result: SignedReviewResult): ReviewerIdentity;
  current(kernelId: string): ReviewerIdentity | undefined;
}

export interface PublicReviewerPin {
  kernelId: string;
  spiffeId: string;
  roles: string[];
  publicKeyPem: string;
}

/**
 * Restricted ES256 compact-JWS profile. The pin/kid is SHA-256(SPKI DER), NOT a
 * certificate fingerprint. This is deliberately not the reference mTLS peer
 * adapter, a CA validator, a general JOSE implementation or a semantic reviewer.
 */
export class PinnedEs256Verifier implements ReviewVerifier {
  private readonly pins = new Map<string, { identity: ReviewerIdentity; key: KeyObject }>();

  pair(pin: PublicReviewerPin): ReviewerIdentity {
    pin = canonicalJsonCopy(pin);
    if (!pin.publicKeyPem.startsWith("-----BEGIN PUBLIC KEY-----")) {
      throw new PublisherError("E_INVALID_RESULT", "a public SPKI PEM is required");
    }
    const key = createPublicKey(pin.publicKeyPem);
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
      throw new PublisherError("E_INVALID_RESULT", "the local profile requires a P-256 public key");
    }
    const identityUrl = new URL(pin.spiffeId);
    if (
      identityUrl.protocol !== "spiffe:" || !identityUrl.hostname ||
      identityUrl.pathname !== `/kernel/${pin.kernelId}` || identityUrl.search || identityUrl.hash ||
      !pin.kernelId || !pin.roles.every((role) => typeof role === "string" && role.length > 0)
    ) {
      throw new PublisherError("E_UNAUTHORIZED_PEER", "invalid paired identity");
    }
    const identity: ReviewerIdentity = {
      kernelId: pin.kernelId,
      spiffeId: pin.spiffeId,
      roles: [...pin.roles],
      trustDomain: identityUrl.hostname,
      keyId: sha256Hex(key.export({ type: "spki", format: "der" })),
    };
    if (this.pins.has(pin.kernelId)) {
      throw new PublisherError("E_DUPLICATE", "revoke a pin before pairing it again");
    }
    this.pins.set(pin.kernelId, { identity, key });
    return structuredClone(identity);
  }

  revoke(kernelId: string): void {
    this.pins.delete(kernelId);
  }

  current(kernelId: string): ReviewerIdentity | undefined {
    const pin = this.pins.get(kernelId);
    return pin ? structuredClone(pin.identity) : undefined;
  }

  verify(result: SignedReviewResult): ReviewerIdentity {
    const signed = canonicalJsonCopy(result);
    if (!isSignedReviewResult(signed)) {
      throw new PublisherError("E_INVALID_RESULT", "malformed signed review");
    }
    const pin = this.pins.get(signed.payload.reviewer.kernelId);
    if (!pin) throw new PublisherError("E_UNAUTHORIZED_PEER", "reviewer is not currently paired");
    const [headerPart, payloadPart, signaturePart] = signed.signature.jws.split(".") as [string, string, string];
    let header: unknown;
    let payload: Buffer;
    let signature: Buffer;
    let expectedPayload: Buffer;
    let canonicalWirePayload: Buffer;
    try {
      const headerText = decodePart(headerPart).toString("utf8");
      header = JSON.parse(headerText);
      // Canonical, two-field headers also rule out duplicate keys and crit/b64.
      if (headerText !== canonicalJson({ alg: "ES256", kid: pin.identity.keyId })) throw new Error("header");
      payload = decodePart(payloadPart);
      signature = decodePart(signaturePart);
      // Check the JSON TYPES of the actual signed bytes, not a coerced native
      // sidecar. Equality below also rejects non-canonical or lossy UTF-8 bytes.
      const wirePayload: unknown = JSON.parse(payload.toString("utf8"));
      if (!isReviewResultPayload(wirePayload)) throw new Error("invalid signed JSON payload");
      canonicalWirePayload = Buffer.from(canonicalJson(wirePayload));
      expectedPayload = Buffer.from(canonicalJson(signed.payload));
    } catch {
      throw new PublisherError("E_INVALID_RESULT", "invalid restricted JWS encoding/header");
    }
    if (
      !header || signed.signature.kid !== pin.identity.keyId || signature.length !== 64 ||
      !payload.equals(canonicalWirePayload) || !payload.equals(expectedPayload) ||
      !verifySignature("sha256", Buffer.from(`${headerPart}.${payloadPart}`), {
        key: pin.key,
        dsaEncoding: "ieee-p1363",
      }, signature)
    ) {
      throw new PublisherError("E_INVALID_RESULT", "signature or signed payload does not match the pin");
    }
    if (signed.payload.reviewer.spiffeId !== pin.identity.spiffeId) {
      throw new PublisherError("E_UNAUTHORIZED_PEER", "signer claimed a different SPIFFE identity");
    }
    return structuredClone(pin.identity);
  }
}

function decodePart(part: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) throw new Error("base64url");
  const decoded = Buffer.from(part, "base64url");
  if (decoded.toString("base64url") !== part) throw new Error("non-canonical base64url");
  return decoded;
}
