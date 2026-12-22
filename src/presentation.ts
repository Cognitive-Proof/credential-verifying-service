/**
 * Verifies a VC 2.0 VerifiablePresentation: the holder's eddsa-rdfc-2022 proof over a challenge and domain, every
 * credential in it (the same stages as /verify), that each is about the holder, and that the expected types are there.
 */
import type { VerifierConfig } from "./config.js";
import type { CredentialVerifier, VerifyOptions } from "./pipeline.js";
import { STAGE_ORDER, StageFailure, toResult, type StageName, type StageResult, type VerificationReport } from "./report.js";
import { verifyDataIntegrity } from "./stages/dataintegrity.js";
import { resolveDid, selectVerificationMethod } from "./stages/did.js";
import { VC2_CONTEXT } from "./stages/identify.js";

const MAX_CREDENTIALS = 10;

export interface PresentationInput {
  presentation: Record<string, unknown>;
  /** The values the caller issued for this exchange. The caller checks they are its own and unused. */
  challenge: string;
  domain: string;
  /** Configured credential type ids that must all be present. */
  expectedTypes: string[];
}

export interface PresentationReport {
  verified: boolean;
  /** The did:key the presentation names; proven only when presentation.status is "pass". */
  holder: string | null;
  presentation: StageResult;
  /** disclosed: the credentialSubject, or null when the credential's own proof didn't verify. */
  credentials: Array<VerificationReport & { disclosed: Record<string, unknown> | null }>;
  errors: Array<{
    /** Index in credentials, when the problem is with one of them. */
    credential?: number;
    stage: StageName | "presentation" | "holderBinding" | "expectedTypes";
    status: StageResult["status"];
    code?: string;
    message?: string;
  }>;
}

const list = (v: unknown): unknown[] => (v === undefined ? [] : Array.isArray(v) ? v : [v]);
const isObject = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);

async function checkHolderProof(config: VerifierConfig, input: PresentationInput, now: Date): Promise<StageResult> {
  const vp = input.presentation as Record<string, any>;
  const malformed = (why: string) => new StageFailure("MALFORMED_PRESENTATION", why);
  if (list(vp["@context"])[0] !== VC2_CONTEXT) throw malformed(`The presentation's first @context must be ${VC2_CONTEXT}.`);
  if (!list(vp.type).includes("VerifiablePresentation")) throw malformed("The presentation's type does not include VerifiablePresentation.");
  if (typeof vp.holder !== "string") throw malformed("The presentation has no holder (a did:key string).");
  const proofs = list(vp.proof);
  if (proofs.length !== 1 || !isObject(proofs[0])) throw malformed(`The presentation has ${proofs.length} proofs; exactly one is needed.`);
  const count = list(vp.verifiableCredential).length;
  if (count > MAX_CREDENTIALS) throw malformed(`The presentation has ${count} credentials; at most ${MAX_CREDENTIALS} are accepted.`);

  const proof = proofs[0];
  if (proof.type !== "DataIntegrityProof") {
    throw new StageFailure("ALG_NOT_ACCEPTED", `The presentation's proof type is ${JSON.stringify(proof.type)}, not DataIntegrityProof.`);
  }
  if (proof.proofPurpose !== "authentication") {
    throw new StageFailure("PURPOSE_MISMATCH", `The presentation's proof purpose is ${JSON.stringify(proof.proofPurpose)}, not authentication.`);
  }
  if (typeof proof.verificationMethod !== "string") throw malformed("The presentation's proof names no verificationMethod.");
  if (proof.challenge !== input.challenge) {
    throw new StageFailure("CHALLENGE_MISMATCH", "The presentation was signed for a different challenge.", { challenge: proof.challenge ?? null });
  }
  // One audience only: a list of domains would let one verifier replay the presentation to another.
  if (proof.domain !== input.domain) {
    throw new StageFailure("DOMAIN_MISMATCH", `The presentation was signed for ${JSON.stringify(proof.domain ?? null)}, not ${JSON.stringify(input.domain)}.`, {
      domain: proof.domain ?? null,
      expected: input.domain,
    });
  }

  const { document } = await resolveDid(vp.holder, { methods: ["key"], staticDocs: {}, fetch: () => Promise.reject(new Error("not used")) });
  if (proof.verificationMethod.split("#")[0] !== vp.holder) {
    throw new StageFailure("KID_NOT_HOLDER", `The presentation was signed by ${proof.verificationMethod}, not by its holder ${vp.holder}.`, {
      kid: proof.verificationMethod,
      holder: vp.holder,
    });
  }
  const key = selectVerificationMethod(document, vp.holder, proof.verificationMethod, "authentication");
  const alg = await verifyDataIntegrity(config, {
    document: vp,
    proof,
    controller: vp.holder,
    key,
    acceptedCryptosuites: ["eddsa-rdfc-2022"],
    purpose: "authentication",
    challenge: input.challenge,
    domain: input.domain,
    now,
  });
  return { status: "pass", message: `Signed by ${vp.holder} for this challenge and domain.`, detail: { verificationMethod: key.id, alg } };
}

export async function verifyPresentation(
  verifier: CredentialVerifier,
  input: PresentationInput,
  opts: Pick<VerifyOptions, "now"> = {},
): Promise<PresentationReport> {
  const now = opts.now ?? new Date();
  const vp = input.presentation;
  const holder = typeof vp.holder === "string" ? vp.holder : null;
  const presentation = await checkHolderProof(verifier.config, input, now).catch(toResult);

  const embedded = list(vp.verifiableCredential).slice(0, MAX_CREDENTIALS);
  const credentials = await Promise.all(
    embedded.map(async (c) => {
      const report = await verifier.verify({ credential: c as Record<string, unknown> }, { now });
      const subject = isObject(c) ? c.credentialSubject : undefined;
      return { ...report, disclosed: report.stages.proof.status === "pass" && isObject(subject) ? subject : null };
    }),
  );

  const errors: PresentationReport["errors"] = [];
  if (presentation.status !== "pass") {
    errors.push({ stage: "presentation", status: presentation.status, code: presentation.code, message: presentation.message });
  }
  credentials.forEach((r, i) => {
    errors.push(...r.errors.map((e) => ({ credential: i, ...e })));
    // `verified` can be false with nothing in r.errors only if a stage was skipped; say so rather than stay silent.
    if (!r.verified && r.errors.length === 0) {
      const stage = STAGE_ORDER.find((n) => r.stages[n].status !== "pass")!;
      errors.push({ credential: i, stage, status: r.stages[stage].status, code: r.stages[stage].code, message: r.stages[stage].message });
    }
    const c = embedded[i];
    const subject = isObject(c) ? c.credentialSubject : undefined;
    const id = isObject(subject) ? subject.id : undefined;
    if (holder === null || typeof id !== "string" || id !== holder) {
      errors.push({
        credential: i,
        stage: "holderBinding",
        status: "fail",
        code: "HOLDER_MISMATCH",
        message: `The credential is about ${JSON.stringify(id ?? null)}, not the holder who signed the presentation (${JSON.stringify(holder)}).`,
      });
    }
  });
  for (const type of new Set(input.expectedTypes)) {
    if (!credentials.some((r) => r.credentialType === type)) {
      errors.push({ stage: "expectedTypes", status: "fail", code: "EXPECTED_TYPE_MISSING", message: `The presentation has no credential of type ${type}.` });
    }
  }

  return {
    verified: presentation.status === "pass" && credentials.every((r) => r.verified) && errors.length === 0,
    holder,
    presentation,
    credentials,
    errors,
  };
}
