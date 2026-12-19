/**
 * Runs every stage and assembles the report. Every stage runs even after another fails, so one
 * call shows everything that is wrong; a stage whose input depends on a failed stage is marked
 * "skipped" with the stage it waited on. With failFast, the pipeline stops at the first failure.
 */
import type { CredentialTypeConfig, VerifierConfig } from "./config.js";
import {
  STAGE_ORDER,
  StageFailure,
  pass,
  skipped,
  type StageName,
  type StageResult,
  type VerificationReport,
} from "./report.js";
import { checkAuthorization, defaultHttpPost, type HttpPost } from "./stages/authorization.js";
import { checkConformance } from "./stages/conformance.js";
import type { FetchLike } from "./stages/did.js";
import { identifyType, parseCredentialJwt, type ParsedCredential } from "./stages/identify.js";
import { resolveSigningKey, verifySignature, type ProofOutcome } from "./stages/proof.js";
import { checkTrustList } from "./stages/trustlist.js";
import { createTrustListProvider, type TrustListProvider } from "./trustlist/provider.js";

export interface VerifyInput {
  /** The VC-JWT (compact JWS). */
  jwt: string;
  /** Issuance time established by the upstream timestamp service (RFC 3339). */
  issuanceTime?: string;
}

export interface VerifyOptions {
  failFast?: boolean;
  now?: Date;
}

export interface VerifierDeps {
  fetch?: FetchLike;
  httpPost?: HttpPost;
  trustList?: TrustListProvider;
}

function toResult(e: unknown): StageResult {
  if (e instanceof StageFailure) {
    const r: StageResult = { status: e.status, code: e.code, message: e.message };
    if (Object.keys(e.detail).length) r.detail = e.detail;
    return r;
  }
  return { status: "fail", code: "INTERNAL_ERROR", message: `Unexpected error: ${(e as Error)?.message ?? String(e)}` };
}

function parseTime(v: unknown): Date | null {
  if (typeof v !== "string" || v === "") return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : new Date(t);
}

export class CredentialVerifier {
  readonly trustList: TrustListProvider;
  private readonly fetch: FetchLike;
  private readonly httpPost: HttpPost;

  constructor(
    readonly config: VerifierConfig,
    deps: VerifierDeps = {},
  ) {
    this.fetch = deps.fetch ?? (globalThis.fetch as unknown as FetchLike);
    this.trustList = deps.trustList ?? createTrustListProvider(config, this.fetch);
    this.httpPost = deps.httpPost ?? defaultHttpPost;
  }

  async verify(input: VerifyInput, opts: VerifyOptions = {}): Promise<VerificationReport> {
    const now = opts.now ?? new Date();
    const stages = {} as Record<StageName, StageResult>;
    let stopped = false;
    const record = (name: StageName, r: StageResult) => {
      stages[name] = r;
      if (opts.failFast && (r.status === "fail" || r.status === "indeterminate")) stopped = true;
    };
    const run = async (name: StageName, fn: () => Promise<StageResult>) => {
      if (stopped) {
        stages[name] = { status: "skipped", code: "FAIL_FAST", message: "Not run: an earlier stage failed and failFast is set." };
        return;
      }
      try {
        record(name, await fn());
      } catch (e) {
        record(name, toResult(e));
      }
    };

    // Stage 0: parse + identify.
    let parsed: ParsedCredential | null = null;
    let type: CredentialTypeConfig | null = null;
    await run("identify", async () => {
      parsed = parseCredentialJwt(input.jwt);
      type = identifyType(this.config, parsed);
      return pass(`${type.name} (${type.id})`, { credentialType: type.id, authority: type.authority });
    });
    const p = parsed as ParsedCredential | null;
    const t = type as CredentialTypeConfig | null;

    // Issuance time: upstream-supplied, else validFrom, else JWT iat/nbf, else verification time.
    let issuance: Date = now;
    let timeSource = "verification-time";
    const supplied = parseTime(input.issuanceTime);
    if (input.issuanceTime !== undefined && !supplied) {
      // An unparseable upstream time is a caller error worth surfacing on the stages that use it.
      timeSource = "invalid-issuanceTime";
    } else if (supplied) {
      issuance = supplied;
      timeSource = "issuanceTime (upstream)";
    } else if (p && parseTime(p.credential.validFrom)) {
      issuance = parseTime(p.credential.validFrom)!;
      timeSource = "validFrom";
    } else if (p && typeof p.payload.iat === "number") {
      issuance = new Date(p.payload.iat * 1000);
      timeSource = "jwt iat";
    } else if (p && typeof p.payload.nbf === "number") {
      issuance = new Date(p.payload.nbf * 1000);
      timeSource = "jwt nbf";
    }
    const timeError = timeSource === "invalid-issuanceTime"
      ? new StageFailure("INVALID_ISSUANCE_TIME", `The supplied issuanceTime ${JSON.stringify(input.issuanceTime)} is not an RFC 3339 time.`)
      : null;

    // Stage 1: proof.
    let key: Omit<ProofOutcome, "alg"> | null = null;
    await run("proof", async () => {
      if (!p) return skipped(["identify"], "the credential could not be parsed.");
      key = await resolveSigningKey(this.config, p, this.fetch);
      const proof = await verifySignature(this.config, p, key);
      return pass(`Signed by ${proof.verificationMethod} (${proof.alg}).`, {
        verificationMethod: proof.verificationMethod,
        alg: proof.alg,
        keyThumbprint: proof.thumbprint,
        didDocument: proof.didDocumentSource,
      });
    });

    // Stage 2: TRQP authorization.
    await run("authorization", async () => {
      if (!p || !t) return skipped(["identify"], "the credential type is unknown, so there is no authority or resource to ask about.");
      if (!p.issuer) throw new StageFailure("MALFORMED_CREDENTIAL", "The credential has no issuer to look up.");
      if (timeError) throw timeError;
      const out = await checkAuthorization(this.config, t, p.issuer, issuance.toISOString(), this.httpPost);
      const warnings = stages.proof?.status === "pass" ? [] : ["The issuer named in the credential was checked, but the proof stage did not confirm the credential is really from that issuer."];
      return pass(
        `${p.issuer} was authorized to ${t.trqp.action} ${t.name} at ${issuance.toISOString()}.`,
        {
          registry: out.registry,
          queriedTime: issuance.toISOString(),
          timeSource,
          evidence: out.response.evidence ?? [],
          ...(out.response.policy_epoch ? { policyEpoch: out.response.policy_epoch } : {}),
        },
        warnings,
      );
    });

    // Stage 3: SHACL.
    await run("conformance", async () => {
      if (!p || !t) return skipped(["identify"], "the credential type is unknown, so there is no shape to apply.");
      const out = await checkConformance(this.config, t, p.credential);
      const warnings = out.violations.filter((v) => v.severity !== "Violation").map((v) => `${v.severity}: ${v.message}`);
      return pass(`Conforms to ${out.shape}.`, { shape: out.shape, focusNode: out.focusNode }, warnings);
    });

    // Stage 4: signer certificate + trust list.
    await run("trustList", async () => {
      if (!p || !p.issuer) return skipped(["identify"], "the credential could not be parsed.");
      if (timeError) throw timeError;
      const k = key as Omit<ProofOutcome, "alg"> | null;
      const out = await checkTrustList(this.config, this.trustList, p.header, p.issuer, k?.thumbprint ?? null, issuance, now);
      return pass(`Signer certificate chains to "${out.anchor}".`, { anchor: out.anchorSubject, chain: out.chain, checks: out.checks });
    });

    // Stage 5: validity period (+ status note).
    await run("validity", async () => {
      if (!p) return skipped(["identify"], "the credential could not be parsed.");
      const skew = this.config.proof.clockSkewSeconds * 1000;
      const cred = p.credential;
      const from = cred.validFrom !== undefined ? parseTime(cred.validFrom) : null;
      const until = cred.validUntil !== undefined ? parseTime(cred.validUntil) : null;
      if (cred.validFrom !== undefined && !from) throw new StageFailure("MALFORMED_CREDENTIAL", `validFrom ${JSON.stringify(cred.validFrom)} is not a valid date-time.`);
      if (cred.validUntil !== undefined && !until) throw new StageFailure("MALFORMED_CREDENTIAL", `validUntil ${JSON.stringify(cred.validUntil)} is not a valid date-time.`);
      if (from && from.getTime() > now.getTime() + skew) {
        throw new StageFailure("CREDENTIAL_NOT_YET_VALID", `The credential is not valid until ${from.toISOString()} (now ${now.toISOString()}).`, { validFrom: from.toISOString() });
      }
      if (until && until.getTime() < now.getTime() - skew) {
        throw new StageFailure("CREDENTIAL_EXPIRED", `The credential expired at ${until.toISOString()} (now ${now.toISOString()}).`, { validUntil: until.toISOString() });
      }
      if (typeof p.payload.exp === "number" && p.payload.exp * 1000 < now.getTime() - skew) {
        throw new StageFailure("CREDENTIAL_EXPIRED", `The JWT expired at ${new Date(p.payload.exp * 1000).toISOString()}.`, { exp: p.payload.exp });
      }
      const warnings = cred.credentialStatus ? ["credentialStatus is present but status lists are not checked in this version."] : [];
      return pass(undefined, { validFrom: from?.toISOString() ?? null, validUntil: until?.toISOString() ?? null }, warnings);
    });

    const errors = STAGE_ORDER.filter((n) => stages[n].status === "fail" || stages[n].status === "indeterminate").map((n) => ({
      stage: n,
      status: stages[n].status,
      code: stages[n].code,
      message: stages[n].message,
    }));
    return {
      verified: STAGE_ORDER.every((n) => stages[n].status === "pass"),
      credentialType: t?.id ?? null,
      issuer: p?.issuer ?? null,
      issuanceTime: timeError ? null : issuance.toISOString(),
      timeSource,
      checkedAt: now.toISOString(),
      stages,
      errors,
    };
  }
}
