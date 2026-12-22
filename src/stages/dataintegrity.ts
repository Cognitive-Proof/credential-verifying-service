/**
 * W3C Data Integrity proofs (`DataIntegrityProof`), verified with Digital Bazaar's cryptosuites:
 *   ecdsa-sd-2023      selective disclosure, for credentials (derived proofs only)
 *   eddsa-rdfc-2022    presentations and status lists
 *   ecdsa-rdfc-2019    status lists
 *
 * An RDF signature covers the statements a document expands to, not its JSON text. The rest of this service reads
 * JSON, so assertPlainJsonLd refuses the JSON-LD features that let the two disagree (see there).
 */
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
import * as Ed25519Multikey from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite as ecdsaRdfc2019 } from "@digitalbazaar/ecdsa-rdfc-2019-cryptosuite";
import { createVerifyCryptosuite } from "@digitalbazaar/ecdsa-sd-2023-cryptosuite";
import { cryptosuite as eddsaRdfc2022 } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import type { JWK } from "jose";
import jsigs from "jsonld-signatures";
import type { VerifierConfig } from "../config.js";
import { StageFailure } from "../report.js";

const SUITES: Record<string, { create: () => unknown; curves: string[] }> = {
  "ecdsa-sd-2023": { create: () => createVerifyCryptosuite(), curves: ["P-256"] },
  "eddsa-rdfc-2022": { create: () => eddsaRdfc2022, curves: ["Ed25519"] },
  "ecdsa-rdfc-2019": { create: () => ecdsaRdfc2019, curves: ["P-256", "P-384"] },
};

export function isDataIntegrity(proof: Record<string, any> | undefined): boolean {
  return proof?.type === "DataIntegrityProof";
}

/**
 * Refuses JSON-LD whose JSON can say something other than the signed statements: inline contexts (which can rename
 * terms), keywords such as @included or @value, and keys written as IRIs. With an IRI key, for example, a holder could
 * respell `validUntil` so the signature still verifies but a reader of the JSON sees no expiry date.
 * Null and empty-array values are refused too: they expand to nothing, so no signature covers them.
 */
export function assertPlainJsonLd(doc: Record<string, unknown>, opts: { nestedContexts?: boolean } = {}): void {
  const refuse = (path: string, why: string): never => {
    throw new StageFailure("JSONLD_NOT_PLAIN", `${path} ${why}, which this verifier doesn't accept in a signed document.`, { path });
  };
  const walk = (value: unknown, path: string, root: boolean): void => {
    if (value === null) refuse(path, "is null");
    if (Array.isArray(value)) {
      if (value.length === 0) refuse(path, "is an empty array");
      value.forEach((v, i) => walk(v, `${path}[${i}]`, false));
      return;
    }
    if (typeof value !== "object") return;
    for (const [key, v] of Object.entries(value as object)) {
      const at = path ? `${path}.${key}` : key;
      if (key === "@context") {
        if (!root && !opts.nestedContexts) refuse(at, "is a nested context");
        const urls = Array.isArray(v) ? v : [v];
        if (!urls.length || !urls.every((u) => typeof u === "string")) refuse(at, "is an inline context, not a list of URLs");
        continue;
      }
      if (key.startsWith("@")) refuse(at, "is a JSON-LD keyword");
      if (key.includes(":")) refuse(at, "is written as an IRI, not a term");
      walk(v, at, false);
    }
  };
  walk(doc, "", true);
}

/** ecdsa-sd-2023 proof values start with a CBOR tag: d95d00 for the issuer's base proof, d95d01 for a derived one. */
export function isBaseProof(proof: Record<string, any>): boolean {
  if (proof.cryptosuite !== "ecdsa-sd-2023" || typeof proof.proofValue !== "string" || !proof.proofValue.startsWith("u")) return false;
  return Buffer.from(proof.proofValue.slice(1, 9), "base64url").subarray(0, 3).equals(Buffer.from([0xd9, 0x5d, 0x00]));
}

/** The resolved key as a Multikey verification method, the one form every cryptosuite takes. */
async function toMultikey(jwk: JWK, id: string, controller: string): Promise<Record<string, unknown>> {
  if (jwk.crv === "Ed25519") {
    const key = await Ed25519Multikey.fromJwk({ jwk, id, controller });
    return key.export({ publicKey: true, includeContext: true });
  }
  // key_ops says "for signatures"; without it the library imports a JWK for key agreement.
  const { kty, crv, x, y } = jwk;
  const key = await EcdsaMultikey.fromJwk({ jwk: { kty, crv, x, y, key_ops: ["verify"] }, id, controller });
  return key.export({ publicKey: true, includeContext: true });
}

export interface DataIntegrityInput {
  document: Record<string, any>;
  proof: Record<string, any>;
  /** The DID that must control the key, and the key selected from its DID document for this purpose. */
  controller: string;
  key: { id: string; jwk: JWK };
  acceptedCryptosuites: string[];
  purpose: "assertionMethod" | "authentication";
  /** For authentication. */
  challenge?: string;
  domain?: string;
  now: Date;
}

/** Verifies the one proof on the document. The caller has already matched the key to the DID and the relationship. */
export async function verifyDataIntegrity(config: VerifierConfig, input: DataIntegrityInput): Promise<string> {
  const { document, proof, key, controller, purpose } = input;
  const name = String(proof.cryptosuite ?? "");
  const suite = Object.hasOwn(SUITES, name) ? SUITES[name] : undefined;
  if (!suite || !input.acceptedCryptosuites.includes(name)) {
    throw new StageFailure("ALG_NOT_ACCEPTED", `Cryptosuite ${JSON.stringify(proof.cryptosuite)} is not accepted here.`, {
      cryptosuite: proof.cryptosuite ?? null,
      accepted: input.acceptedCryptosuites,
    });
  }
  if (isBaseProof(proof)) {
    throw new StageFailure(
      "BASE_PROOF_PRESENTED",
      "This is the issuer's base proof, which only the holder's wallet should have: it can disclose every field. Present a derived proof.",
      { cryptosuite: name },
    );
  }
  if (!suite.curves.includes(String(key.jwk.crv))) {
    throw new StageFailure("KEY_ALG_MISMATCH", `The key ${key.id} (${key.jwk.crv ?? key.jwk.kty}) cannot be used with ${name}.`, {
      kid: key.id,
      cryptosuite: name,
      accepted: suite.curves,
    });
  }
  // The library checks these dates' syntax but not their meaning.
  if (proof.expires !== undefined) {
    const expires = Date.parse(String(proof.expires));
    if (Number.isNaN(expires) || expires < input.now.getTime() - config.proof.clockSkewSeconds * 1000) {
      throw new StageFailure("PROOF_EXPIRED", `The proof expired at ${String(proof.expires)}.`, { expires: proof.expires });
    }
  }
  assertPlainJsonLd(document, { nestedContexts: purpose === "authentication" });

  const vm = await toMultikey(key.jwk, key.id, controller);
  const refused: string[] = [];
  const documentLoader = async (url: string) => {
    if (url === proof.verificationMethod) return { contextUrl: null, documentUrl: url, document: vm };
    if (config.contexts.has(url)) return { contextUrl: null, documentUrl: url, document: config.contexts.get(url) };
    refused.push(url);
    throw new Error(`${url} is not pinned`);
  };
  const purposes = jsigs.purposes;
  const controllerDoc = { id: controller, [purpose]: [key.id] };
  const result = await jsigs.verify(document, {
    suite: new DataIntegrityProof({ cryptosuite: suite.create() }),
    purpose:
      purpose === "assertionMethod"
        ? new purposes.AssertionProofPurpose({ controller: controllerDoc })
        : new purposes.AuthenticationProofPurpose({ controller: controllerDoc, challenge: input.challenge, domain: input.domain }),
    documentLoader,
  });
  if (result.verified) return name;
  if (refused.length) {
    throw new StageFailure("CONTEXT_NOT_ALLOWED", `The document needs ${refused[0]}, which this verifier does not have pinned.`, { refused });
  }
  const first = result.results?.find((r: any) => r.error)?.error ?? result.error;
  const error: string = (Array.isArray(first) ? first[0] : (first?.errors?.[0] ?? first))?.message ?? "unknown error";
  throw new StageFailure(
    "SIGNATURE_INVALID",
    `The ${name} proof does not verify with ${key.id}: the document was altered or signed with a different key.`,
    { cryptosuite: name, kid: key.id, error },
  );
}
