/**
 * Stage 1: verify the VC-JWT signature against the issuer's DID-published assertion key.
 */
import { calculateJwkThumbprint, compactVerify, importJWK, type JWK } from "jose";
import jsigs from "jsonld-signatures";
import { Ed25519Signature2018 } from "@digitalbazaar/ed25519-signature-2018";
import { Ed25519Signature2020 } from "@digitalbazaar/ed25519-signature-2020";
import type { VerifierConfig } from "../config.js";
import { StageFailure } from "../report.js";
import { assertPlainJsonLd, isDataIntegrity, verifyDataIntegrity } from "./dataintegrity.js";
import { resolveDid, selectVerificationMethod, type DidDocument, type FetchLike } from "./did.js";
import type { ParsedCredential } from "./identify.js";

export interface ProofOutcome {
  verificationMethod: string;
  jwk: JWK;
  /** RFC 7638 thumbprint of the key that verified the signature. */
  thumbprint: string;
  alg: string;
  didDocumentSource: string;
  /** The issuer's resolved DID document. */
  didDocument: DidDocument;
}

/**
 * Resolves the key. Split from signature checking so the trust-list stage can still compare the
 * certificate with the DID key when only the signature is bad.
 */
export async function resolveSigningKey(
  config: VerifierConfig,
  parsed: ParsedCredential,
  fetchImpl: FetchLike,
): Promise<Omit<ProofOutcome, "alg">> {
  if (!parsed.issuer) {
    throw new StageFailure("MALFORMED_CREDENTIAL", "The credential has no issuer (expected `issuer` as a DID string or {id}).");
  }
  const { document, source } = await resolveDid(parsed.issuer, {
    methods: config.proof.didMethods,
    staticDocs: config.proof.didDocuments,
    fetch: fetchImpl,
  });
  const vm = selectVerificationMethod(document, parsed.issuer, parsed.header.kid, "assertionMethod");
  const thumbprint = await calculateJwkThumbprint(vm.jwk as any, "sha256").catch((e: Error) => {
    throw new StageFailure("UNSUPPORTED_KEY", `Cannot use the key ${vm.id}: ${e.message}.`, { kid: vm.id });
  });
  return { verificationMethod: vm.id, jwk: vm.jwk, thumbprint, didDocumentSource: source, didDocument: document };
}

export async function verifySignature(
  config: VerifierConfig,
  parsed: ParsedCredential,
  key: Omit<ProofOutcome, "alg">,
): Promise<ProofOutcome> {
  const alg = parsed.header.alg;
  if (typeof alg !== "string" || alg === "" || alg.toLowerCase() === "none") {
    throw new StageFailure("ALG_NOT_ACCEPTED", `The JWT header alg is ${JSON.stringify(alg)}; an unsigned credential is never accepted.`);
  }
  if (!config.proof.acceptedAlgs.includes(alg)) {
    throw new StageFailure("ALG_NOT_ACCEPTED", `Signature algorithm ${alg} is not accepted by this verifier.`, {
      alg,
      accepted: config.proof.acceptedAlgs,
    });
  }

  // iss (header or payload claim), if present, must agree with the credential's issuer.
  for (const [where, value] of [
    ["header.iss", parsed.header.iss],
    ["payload.iss", parsed.payload.iss],
  ] as const) {
    if (value !== undefined && value !== parsed.issuer) {
      throw new StageFailure("ISSUER_MISMATCH", `The JWT ${where} (${String(value)}) differs from the credential issuer (${parsed.issuer}).`, {
        [where]: value,
        issuer: parsed.issuer,
      });
    }
  }

  let publicKey;
  try {
    publicKey = await importJWK(key.jwk, alg);
  } catch (e) {
    throw new StageFailure("KEY_ALG_MISMATCH", `The issuer key ${key.verificationMethod} cannot be used with alg ${alg}: ${(e as Error).message}.`, {
      alg,
      kid: key.verificationMethod,
      keyType: `${key.jwk.kty}${key.jwk.crv ? `/${key.jwk.crv}` : ""}`,
    });
  }

  try {
    await compactVerify(parsed.jwt, publicKey, { algorithms: [alg] });
  } catch (e) {
    const name = (e as any)?.code ?? (e as Error).name;
    throw new StageFailure(
      "SIGNATURE_INVALID",
      `The signature does not verify with the issuer's key ${key.verificationMethod}: the credential was altered or signed with a different key.`,
      { alg, kid: key.verificationMethod, keyThumbprint: key.thumbprint, error: name },
    );
  }
  return { ...key, alg };
}

const LD_SUITES: Record<string, () => unknown> = {
  Ed25519Signature2018: () => new Ed25519Signature2018(),
  Ed25519Signature2020: () => new Ed25519Signature2020(),
};

/**
 * A JSON-LD document loader that never touches the network: configured (digest-pinned) contexts, and the
 * issuer's already-resolved DID document and its verification methods.
 */
export function lockedLoader(config: VerifierConfig, did: string, didDocument: DidDocument) {
  return async (url: string) => {
    if (config.contexts.has(url)) return { contextUrl: null, documentUrl: url, document: config.contexts.get(url) };
    const [base, fragment] = url.split("#");
    if (base === did) {
      if (!fragment) return { contextUrl: null, documentUrl: url, document: didDocument };
      const vm = (didDocument.verificationMethod ?? []).find((v: any) => v?.id === url || v?.id === `#${fragment}`);
      if (vm) return { contextUrl: null, documentUrl: url, document: { "@context": didDocument["@context"], ...vm, id: url } };
    }
    throw new StageFailure("CONTEXT_NOT_ALLOWED", `The proof needs ${url}, which this verifier does not have pinned.`, { url });
  };
}

/**
 * Verifies the embedded Linked Data proof (signature and assertionMethod purpose only; dates are the validity
 * stage's job). The key must already be resolved from the issuer's DID document.
 */
export async function verifyLdProof(
  config: VerifierConfig,
  parsed: ParsedCredential,
  key: Omit<ProofOutcome, "alg">,
  now: Date,
): Promise<ProofOutcome> {
  const proof = parsed.proof!;
  if (!config.proof.acceptedProofTypes.includes(proof.type)) {
    throw new StageFailure("ALG_NOT_ACCEPTED", `Proof type ${proof.type} is not accepted by this verifier.`, {
      proofType: proof.type,
      accepted: config.proof.acceptedProofTypes,
    });
  }
  if (proof.proofPurpose !== "assertionMethod") {
    throw new StageFailure("KEY_NOT_AUTHORIZED_FOR_ASSERTION", `The proof's purpose is ${JSON.stringify(proof.proofPurpose)}, not assertionMethod.`, {
      proofPurpose: proof.proofPurpose,
    });
  }
  if (isDataIntegrity(proof)) {
    const alg = await verifyDataIntegrity(config, {
      document: parsed.credential,
      proof,
      controller: parsed.issuer!,
      key: { id: key.verificationMethod, jwk: key.jwk },
      acceptedCryptosuites: config.proof.acceptedCryptosuites,
      purpose: "assertionMethod",
      now,
    });
    return { ...key, alg };
  }
  assertPlainJsonLd(parsed.credential);
  const suite = LD_SUITES[proof.type];
  if (!suite) throw new StageFailure("ALG_NOT_ACCEPTED", `Proof type ${proof.type} is not supported.`, { proofType: proof.type });
  const result = await jsigs.verify(parsed.credential, {
    suite: suite(),
    purpose: new jsigs.purposes.AssertionProofPurpose(),
    documentLoader: lockedLoader(config, parsed.issuer!, key.didDocument),
  });
  if (!result.verified) {
    const errors: any[] = (result.results ?? []).map((r: any) => r.error).filter(Boolean);
    if (result.error) errors.push(...(result.error.errors ?? [result.error]));
    const first = errors[0];
    if (first instanceof StageFailure) throw first;
    const message: string = first?.message ?? "unknown error";
    if (/context|document loader|URL could not be dereferenced/i.test(message)) {
      throw new StageFailure("CONTEXT_NOT_ALLOWED", `The proof could not be checked: ${message}`, { error: message });
    }
    throw new StageFailure(
      "SIGNATURE_INVALID",
      `The ${proof.type} proof does not verify with the issuer's key ${key.verificationMethod}: the credential was altered or signed with a different key.`,
      { proofType: proof.type, kid: key.verificationMethod, keyThumbprint: key.thumbprint, error: message },
    );
  }
  return { ...key, alg: proof.type };
}
