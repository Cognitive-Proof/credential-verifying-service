/**
 * Stage 0: parse the VC-JWT (without trusting it yet) and match the credential against the
 * configured credential types. Only configured types are accepted, so an issuer can never
 * steer the verifier to a schema of its own choosing.
 */
import type { CredentialTypeConfig, VerifierConfig } from "../config.js";
import { StageFailure } from "../report.js";

export const VC2_CONTEXT = "https://www.w3.org/ns/credentials/v2";

export interface ParsedCredential {
  /** vc-jwt: a compact JWS; ldp: a JSON-LD credential with an embedded proof (Data Integrity / Linked Data proof). */
  format: "vc-jwt" | "ldp";
  /** The compact JWS ("" for ldp). */
  jwt: string;
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  /** For ldp: the embedded proof. */
  proof?: Record<string, any>;
  /** The credential JSON-LD document (the payload itself for VC-JOSE, or payload.vc for VC 1.1 JWTs). */
  credential: Record<string, any>;
  /** Issuer as claimed by the credential (not yet proven). */
  issuer: string | null;
}

function b64urlJson(part: string, what: string): Record<string, unknown> {
  let text: string;
  try {
    text = Buffer.from(part, "base64url").toString("utf8");
  } catch {
    throw new StageFailure("MALFORMED_CREDENTIAL", `The JWT ${what} is not base64url.`);
  }
  try {
    const v = JSON.parse(text);
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("not an object");
    return v;
  } catch (e) {
    throw new StageFailure("MALFORMED_CREDENTIAL", `The JWT ${what} is not a JSON object: ${(e as Error).message}`);
  }
}

export function issuerOf(credential: Record<string, any>): string | null {
  const iss = credential.issuer;
  if (typeof iss === "string") return iss;
  if (iss && typeof iss === "object" && typeof iss.id === "string") return iss.id;
  return null;
}

/** Decodes a compact JWS carrying a credential. Throws StageFailure(MALFORMED_CREDENTIAL). */
export function parseCredentialJwt(jwt: string): ParsedCredential {
  if (typeof jwt !== "string" || jwt.trim() === "") {
    throw new StageFailure("MALFORMED_CREDENTIAL", "No credential was supplied (expected a compact JWS string).");
  }
  const parts = jwt.trim().split(".");
  if (parts.length !== 3) {
    throw new StageFailure(
      "MALFORMED_CREDENTIAL",
      `A VC-JWT is a compact JWS with 3 dot-separated parts; this has ${parts.length}.`,
      parts.length === 5 ? { hint: "5 parts looks like an encrypted JWE, which is not supported" } : {},
    );
  }
  const header = b64urlJson(parts[0], "header");
  const payload = b64urlJson(parts[1], "payload");
  const credential = (payload.vc && typeof payload.vc === "object" ? payload.vc : payload) as Record<string, any>;
  let issuer = issuerOf(credential);
  if (!issuer && typeof payload.iss === "string") issuer = payload.iss;
  return { format: "vc-jwt", jwt: jwt.trim(), header, payload, credential, issuer };
}

/**
 * Takes a JSON-LD credential with one embedded proof. The proof's verificationMethod plays the part of the JWT
 * header's kid, so the proof and trust-list stages treat both formats alike.
 */
export function parseCredentialLd(credential: unknown): ParsedCredential {
  if (!credential || typeof credential !== "object" || Array.isArray(credential)) {
    throw new StageFailure("MALFORMED_CREDENTIAL", "The credential is not a JSON object.");
  }
  const cred = credential as Record<string, any>;
  const proofs = asArray(cred.proof);
  if (proofs.length === 0) throw new StageFailure("MALFORMED_CREDENTIAL", "The credential has no embedded proof.");
  if (proofs.length > 1) {
    throw new StageFailure("MALFORMED_CREDENTIAL", `The credential has ${proofs.length} proofs; this verifier takes one.`);
  }
  const proof = proofs[0] as Record<string, any>;
  if (!proof || typeof proof !== "object" || typeof proof.type !== "string" || typeof proof.verificationMethod !== "string") {
    throw new StageFailure("MALFORMED_CREDENTIAL", "The credential's proof needs a type and a verificationMethod.");
  }
  return {
    format: "ldp",
    jwt: "",
    header: { kid: proof.verificationMethod, alg: proof.cryptosuite ?? proof.type },
    payload: cred,
    credential: cred,
    proof,
    issuer: issuerOf(cred),
  };
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : v === undefined ? [] : [v];
}

/** Matches the credential against configured types by `type` term and context URL. */
export function identifyType(config: VerifierConfig, parsed: ParsedCredential): CredentialTypeConfig {
  const cred = parsed.credential;
  const types = asArray(cred.type).filter((t): t is string => typeof t === "string");
  const contexts = asArray(cred["@context"]).filter((c): c is string => typeof c === "string");

  if (types.length === 0) {
    throw new StageFailure("MALFORMED_CREDENTIAL", "The credential has no `type`.");
  }
  if (!types.includes("VerifiableCredential")) {
    throw new StageFailure("MALFORMED_CREDENTIAL", "The credential's `type` does not include VerifiableCredential.", { type: types });
  }

  const byType = config.credentialTypes.filter((t) => types.includes(t.vcType));
  if (byType.length === 0) {
    throw new StageFailure(
      "UNKNOWN_CREDENTIAL_TYPE",
      `None of the credential's types (${types.join(", ")}) is configured on this verifier.`,
      { type: types, configured: config.credentialTypes.map((t) => `${t.vcType} (${t.id})`) },
    );
  }

  const matches = byType.filter((t) => contexts.includes(t.context.url));
  if (matches.length === 0) {
    throw new StageFailure(
      "CONTEXT_MISMATCH",
      `The credential has type ${byType[0].vcType} but does not use a configured context version for it.`,
      { credentialContexts: contexts, expectedOneOf: byType.map((t) => t.context.url) },
    );
  }
  if (matches.length > 1) {
    throw new StageFailure(
      "AMBIGUOUS_CREDENTIAL_TYPE",
      "The credential matches more than one configured credential type.",
      { matches: matches.map((t) => t.id) },
    );
  }
  // A Data Integrity credential uses exactly the VC 2.0 context and its type's: any other context, even a pinned one,
  // could give a term another meaning than the one the rest of this service reads into it.
  if (parsed.proof?.type === "DataIntegrityProof") {
    const expected = [VC2_CONTEXT, matches[0].context.url];
    if (JSON.stringify(cred["@context"]) !== JSON.stringify(expected)) {
      throw new StageFailure("CONTEXT_MISMATCH", `A ${matches[0].vcType} must have exactly the contexts ${expected.join(" and ")}, in that order.`, {
        credentialContexts: cred["@context"],
        expected,
      });
    }
  }
  return matches[0];
}
