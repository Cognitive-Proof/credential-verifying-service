/**
 * Minimal DID resolution for did:web and did:key (Ed25519, P-256), plus verification-method
 * selection. Static DID documents from the config take precedence over the network.
 */
import { ECDH } from "node:crypto";
import type { JWK } from "jose";
import { StageFailure } from "../report.js";

export type FetchLike = (url: string, init?: { signal?: AbortSignal; headers?: Record<string, string>; redirect?: "error" }) => Promise<{
  ok: boolean;
  status: number;
  text(): Promise<string>;
  /** Needed for status lists, which are read with a size limit. */
  body?: ReadableStream<Uint8Array> | null;
}>;

export type DidDocument = Record<string, any>;

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58btcDecode(s: string): Uint8Array {
  let n = 0n;
  for (const ch of s) {
    const i = B58.indexOf(ch);
    if (i < 0) throw new Error(`invalid base58 character '${ch}'`);
    n = n * 58n + BigInt(i);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const ch of s) {
    if (ch !== "1") break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

/** Multikey (publicKeyMultibase) -> JWK. Supports Ed25519 (multicodec bytes ed01) and P-256 (8024, a compressed point). */
export function multikeyToJwk(multibase: string): JWK {
  if (!multibase.startsWith("z")) throw new Error("only base58btc ('z') multibase keys are supported");
  const bytes = base58btcDecode(multibase.slice(1));
  if (bytes[0] === 0xed && bytes[1] === 0x01 && bytes.length === 34) {
    return { kty: "OKP", crv: "Ed25519", x: Buffer.from(bytes.slice(2)).toString("base64url") };
  }
  if (bytes[0] === 0x80 && bytes[1] === 0x24 && bytes.length === 35) {
    let point: Buffer;
    try {
      point = ECDH.convertKey(bytes.slice(2), "prime256v1", undefined, undefined, "uncompressed") as Buffer;
    } catch {
      throw new Error("the P-256 key is not a point on the curve");
    }
    return { kty: "EC", crv: "P-256", x: point.subarray(1, 33).toString("base64url"), y: point.subarray(33, 65).toString("base64url") };
  }
  throw new Error(`unsupported multicodec key prefix 0x${Buffer.from(bytes.slice(0, 2)).toString("hex")} (only Ed25519 and P-256 are supported)`);
}

/** did:web:example.com:path -> https://example.com/path/did.json */
export function didWebUrl(did: string): string {
  const parts = did.slice("did:web:".length).split(":");
  const host = decodeURIComponent(parts[0]);
  if (!host) throw new Error("empty did:web host");
  const path = parts.slice(1).map(decodeURIComponent);
  return path.length ? `https://${host}/${path.join("/")}/did.json` : `https://${host}/.well-known/did.json`;
}

/** The HTTPS origin a did:web identifier names (used to bind certificates to the issuer). */
export function didWebOrigin(did: string): string | null {
  if (!did.startsWith("did:web:")) return null;
  try {
    return new URL(didWebUrl(did)).origin;
  } catch {
    return null;
  }
}

function didKeyDocument(did: string): DidDocument {
  const mb = did.slice("did:key:".length);
  try {
    multikeyToJwk(mb);
  } catch (e) {
    throw new StageFailure("DID_RESOLUTION_FAILED", `Cannot decode ${did}: ${(e as Error).message}.`, { did });
  }
  const vmId = `${did}#${mb}`;
  return {
    id: did,
    verificationMethod: [{ id: vmId, type: "Multikey", controller: did, publicKeyMultibase: mb }],
    assertionMethod: [vmId],
    authentication: [vmId],
  };
}

export async function resolveDid(
  did: string,
  opts: { methods: string[]; staticDocs: Record<string, DidDocument>; fetch: FetchLike; timeoutMs?: number },
): Promise<{ document: DidDocument; source: string }> {
  const m = /^did:([a-z0-9]+):/.exec(did);
  if (!m) throw new StageFailure("DID_RESOLUTION_FAILED", `The issuer "${did}" is not a DID.`, { issuer: did });
  const method = m[1];
  if (!opts.methods.includes(method)) {
    throw new StageFailure("DID_METHOD_NOT_SUPPORTED", `DID method did:${method} is not accepted by this verifier.`, {
      issuer: did,
      accepted: opts.methods.map((x) => `did:${x}`),
    });
  }

  let document: DidDocument;
  let source: string;
  if (opts.staticDocs[did]) {
    document = opts.staticDocs[did];
    source = "config:proof.didDocuments";
  } else if (method === "key") {
    document = didKeyDocument(did);
    source = "did:key (derived)";
  } else if (method === "web") {
    let url: string;
    try {
      url = didWebUrl(did);
    } catch (e) {
      throw new StageFailure("DID_RESOLUTION_FAILED", `Malformed did:web "${did}": ${(e as Error).message}.`, { issuer: did });
    }
    source = url;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), opts.timeoutMs ?? 5000);
    let res;
    try {
      res = await opts.fetch(url, { signal: ac.signal, headers: { accept: "application/did+json, application/json" } });
    } catch (e) {
      throw new StageFailure("DID_RESOLUTION_FAILED", `Could not fetch the DID document for ${did} from ${url}: ${(e as Error).message}.`, {
        issuer: did,
        url,
      });
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) {
      throw new StageFailure("DID_RESOLUTION_FAILED", `Fetching the DID document for ${did} returned HTTP ${res.status}.`, {
        issuer: did,
        url,
        httpStatus: res.status,
      });
    }
    try {
      document = JSON.parse(await res.text());
    } catch (e) {
      throw new StageFailure("DID_RESOLUTION_FAILED", `The DID document at ${url} is not valid JSON.`, { issuer: did, url });
    }
  } else {
    throw new StageFailure("DID_METHOD_NOT_SUPPORTED", `DID method did:${method} has no resolver.`, { issuer: did });
  }

  if (document?.id !== did) {
    throw new StageFailure("DID_RESOLUTION_FAILED", `The resolved DID document's id (${document?.id}) is not ${did}.`, {
      issuer: did,
      documentId: document?.id ?? null,
      source,
    });
  }
  return { document, source };
}

function absId(id: string, did: string): string {
  return id.startsWith("#") ? `${did}${id}` : id;
}

export interface SelectedMethod {
  id: string;
  type: string;
  jwk: JWK;
}

/**
 * Picks the verification method named by `kid` (absolute DID URL or "#fragment"). It must be
 * listed under the given relationship. With no kid, a document with exactly one such method is used.
 */
export function selectVerificationMethod(
  document: DidDocument,
  did: string,
  kid: unknown,
  relationship: "assertionMethod" | "authentication",
): SelectedMethod {
  const methods: any[] = Array.isArray(document.verificationMethod) ? document.verificationMethod : [];
  const assertion: any[] = Array.isArray(document[relationship]) ? document[relationship] : [];
  const assertionIds = assertion.map((a) => absId(typeof a === "string" ? a : a?.id ?? "", did));

  let wanted: string;
  if (typeof kid === "string" && kid !== "") {
    wanted = absId(kid, did);
    const kidDid = wanted.split("#")[0];
    if (kidDid !== did) {
      throw new StageFailure("KID_NOT_ISSUER", `The signing key (kid ${wanted}) does not belong to ${did}.`, { kid: wanted, issuer: did });
    }
  } else if (assertionIds.length === 1) {
    wanted = assertionIds[0];
  } else {
    throw new StageFailure(
      "VERIFICATION_METHOD_NOT_FOUND",
      `The proof names no key and the DID document has ${assertionIds.length} assertion methods, so the signing key is ambiguous.`,
      { assertionMethods: assertionIds },
    );
  }

  const embedded = assertion.find((a) => typeof a === "object" && absId(a.id ?? "", did) === wanted);
  const vm = embedded ?? methods.find((v) => absId(v?.id ?? "", did) === wanted);
  if (!vm) {
    throw new StageFailure("VERIFICATION_METHOD_NOT_FOUND", `The DID document for ${did} has no verification method ${wanted}.`, {
      kid: wanted,
      available: methods.map((v) => absId(v?.id ?? "", did)),
    });
  }
  if (!assertionIds.includes(wanted)) {
    throw new StageFailure(
      relationship === "assertionMethod" ? "KEY_NOT_AUTHORIZED_FOR_ASSERTION" : "KEY_NOT_AUTHORIZED_FOR_AUTHENTICATION",
      `Key ${wanted} exists in the DID document but is not listed under ${relationship}, so it may not sign ${relationship === "assertionMethod" ? "credentials" : "presentations"}.`,
      { kid: wanted, assertionMethods: assertionIds },
    );
  }

  let jwk: JWK;
  if (vm.publicKeyJwk && typeof vm.publicKeyJwk === "object") {
    if ("d" in vm.publicKeyJwk) {
      throw new StageFailure("UNSUPPORTED_KEY", `Verification method ${wanted} publishes a private key (JWK "d"); refusing to use it.`, { kid: wanted });
    }
    jwk = { ...vm.publicKeyJwk };
  } else if (typeof vm.publicKeyMultibase === "string") {
    try {
      jwk = multikeyToJwk(vm.publicKeyMultibase);
    } catch (e) {
      throw new StageFailure("UNSUPPORTED_KEY", `Verification method ${wanted}: ${(e as Error).message}.`, { kid: wanted });
    }
  } else if (typeof vm.publicKeyBase58 === "string" && vm.type === "Ed25519VerificationKey2018") {
    // Ed25519VerificationKey2018 (used by Ed25519Signature2018, e.g. Credo): the raw 32-byte key in base58btc.
    let raw: Uint8Array;
    try {
      raw = base58btcDecode(vm.publicKeyBase58);
    } catch (e) {
      throw new StageFailure("UNSUPPORTED_KEY", `Verification method ${wanted}: ${(e as Error).message}.`, { kid: wanted });
    }
    if (raw.length !== 32) {
      throw new StageFailure("UNSUPPORTED_KEY", `Verification method ${wanted}: an Ed25519 key is 32 bytes, this is ${raw.length}.`, { kid: wanted });
    }
    jwk = { kty: "OKP", crv: "Ed25519", x: Buffer.from(raw).toString("base64url") };
  } else {
    throw new StageFailure("UNSUPPORTED_KEY", `Verification method ${wanted} has neither publicKeyJwk, publicKeyMultibase nor an Ed25519 publicKeyBase58.`, { kid: wanted });
  }
  return { id: wanted, type: String(vm.type ?? ""), jwk };
}
