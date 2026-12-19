/**
 * Stage 1: verify the VC-JWT signature against the issuer's DID-published assertion key.
 */
import { calculateJwkThumbprint, compactVerify, importJWK, type JWK } from "jose";
import type { VerifierConfig } from "../config.js";
import { StageFailure } from "../report.js";
import { resolveDid, selectAssertionMethod, type FetchLike } from "./did.js";
import type { ParsedCredential } from "./identify.js";

export interface ProofOutcome {
  verificationMethod: string;
  jwk: JWK;
  /** RFC 7638 thumbprint of the key that verified the signature. */
  thumbprint: string;
  alg: string;
  didDocumentSource: string;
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
  const vm = selectAssertionMethod(document, parsed.issuer, parsed.header.kid);
  const thumbprint = await calculateJwkThumbprint(vm.jwk as any, "sha256").catch((e: Error) => {
    throw new StageFailure("UNSUPPORTED_KEY", `Cannot use the key ${vm.id}: ${e.message}.`, { kid: vm.id });
  });
  return { verificationMethod: vm.id, jwk: vm.jwk, thumbprint, didDocumentSource: source };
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
