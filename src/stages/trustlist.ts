/**
 * Stage 4: signer certificate (from the JWS protected header's x5c) and trust list.
 *
 *  a. parse x5c (leaf first)
 *  b. key match: the leaf's public key is the key that verified the signature (JWK thumbprints)
 *  c. identity binding: the leaf's SAN URI is the did:web issuer's origin
 *  d. chain: builds from the leaf through x5c intermediates to a trust-list anchor, checking
 *     signatures, CA constraints and validity periods
 *  e. usage: leaf keyUsage digitalSignature and the required EKUs
 *  f. the anchor was "trusted" at the issuance time (status history)
 *
 * Every sub-check runs (where its inputs exist) and is listed in detail.checks; the first
 * failure decides the stage's code.
 */
import { createHash, createPublicKey } from "node:crypto";
import * as x509 from "@peculiar/x509";
import { calculateJwkThumbprint } from "jose";
import type { VerifierConfig } from "../config.js";
import { StageFailure } from "../report.js";
import { statusAt, TrustListError, type TrustAnchor, type TrustListProvider } from "../trustlist/provider.js";
import { didWebOrigin } from "./did.js";

export interface TrustListOutcome {
  anchor: string;
  anchorSubject: string;
  chain: string[];
  checks: Check[];
}

interface Check {
  check: string;
  ok: boolean | null; // null = could not run
  detail: string;
  code?: string;
}

const MAX_DEPTH = 8;
const chainCache = new Map<string, { chain: x509.X509Certificate[]; anchor: TrustAnchor }>();

function sameCert(a: x509.X509Certificate, b: x509.X509Certificate): boolean {
  return Buffer.from(a.rawData).equals(Buffer.from(b.rawData));
}

function sameKeyAndName(a: x509.X509Certificate, b: x509.X509Certificate): boolean {
  return a.subject === b.subject && Buffer.from(a.publicKey.rawData).equals(Buffer.from(b.publicKey.rawData));
}

async function signedBy(child: x509.X509Certificate, issuer: x509.X509Certificate): Promise<boolean> {
  try {
    return await child.verify({ publicKey: issuer.publicKey, signatureOnly: true });
  } catch {
    return false;
  }
}

export async function spkiThumbprint(cert: x509.X509Certificate): Promise<string> {
  const jwk = createPublicKey({ key: Buffer.from(cert.publicKey.rawData), format: "der", type: "spki" }).export({ format: "jwk" });
  return calculateJwkThumbprint(jwk as any, "sha256");
}

/** Builds leaf -> ... -> anchor. Throws StageFailure with the exact link that failed. */
async function buildChain(certs: x509.X509Certificate[], anchors: TrustAnchor[]): Promise<{ chain: x509.X509Certificate[]; anchor: TrustAnchor }> {
  const key = createHash("sha256").update(certs.map((c) => Buffer.from(c.rawData).toString("base64")).join(".")).digest("hex");
  const hit = chainCache.get(key);
  if (hit && anchors.includes(hit.anchor)) return hit;

  const chain: x509.X509Certificate[] = [certs[0]];
  const pool = certs.slice(1);
  let current = certs[0];
  for (let depth = 0; depth < MAX_DEPTH; depth++) {
    // The current certificate is itself an anchor.
    const direct = anchors.find((a) => sameCert(a.cert, current) || sameKeyAndName(a.cert, current));
    if (direct) return remember(key, chain, direct);

    // Issued by an anchor?
    const anchorCandidates = anchors.filter((a) => a.cert.subject === current.issuer);
    for (const a of anchorCandidates) {
      if (await signedBy(current, a.cert)) {
        chain.push(a.cert);
        return remember(key, chain, a);
      }
    }
    // Issued by an intermediate in x5c?
    const poolCandidates = pool.filter((c) => c.subject === current.issuer && !chain.includes(c));
    let next: x509.X509Certificate | undefined;
    for (const c of poolCandidates) {
      if (await signedBy(current, c)) {
        next = c;
        break;
      }
    }
    if (!next) {
      if (anchorCandidates.length || poolCandidates.length) {
        throw new StageFailure("CHAIN_INVALID", `The signature on "${current.subject}" does not verify with the key of its named issuer "${current.issuer}".`, {
          certificate: current.subject,
          issuer: current.issuer,
        });
      }
      const selfSigned = current.subject === current.issuer;
      throw new StageFailure(
        "SIGNER_NOT_ON_TRUST_LIST",
        selfSigned
          ? `The certificate chain ends at the self-signed "${current.subject}", which is not on the trust list.`
          : `The certificate chain reaches "${current.subject}", issued by "${current.issuer}", which is neither on the trust list nor included in x5c.`,
        { chain: chain.map((c) => c.subject), trustedAnchors: anchors.map((a) => `${a.name}: ${a.cert.subject}`) },
      );
    }
    chain.push(next);
    current = next;
  }
  throw new StageFailure("CHAIN_INVALID", `The certificate chain is longer than ${MAX_DEPTH} certificates.`, { chain: chain.map((c) => c.subject) });
}

function remember(key: string, chain: x509.X509Certificate[], anchor: TrustAnchor) {
  if (chainCache.size > 1000) chainCache.clear();
  const v = { chain, anchor };
  chainCache.set(key, v);
  return v;
}

function validityProblem(cert: x509.X509Certificate, t: Date, label: string): { code: string; detail: string } | null {
  if (t < cert.notBefore) {
    return { code: "CERT_NOT_YET_VALID", detail: `"${cert.subject}" is not valid until ${cert.notBefore.toISOString()} (checked at ${label} ${t.toISOString()})` };
  }
  if (t > cert.notAfter) {
    return { code: "CERT_EXPIRED", detail: `"${cert.subject}" expired ${cert.notAfter.toISOString()} (checked at ${label} ${t.toISOString()})` };
  }
  return null;
}

export async function checkTrustList(
  config: VerifierConfig,
  provider: TrustListProvider,
  header: Record<string, unknown>,
  issuer: string,
  signingKeyThumbprint: string | null,
  issuanceTime: Date,
  now: Date,
): Promise<TrustListOutcome> {
  const checks: Check[] = [];
  const fail = (check: string, code: string, detail: string) => checks.push({ check, ok: false, code, detail });
  const ok = (check: string, detail: string) => checks.push({ check, ok: true, detail });
  const cannot = (check: string, detail: string) => checks.push({ check, ok: null, detail });

  // a. x5c
  const x5c = header.x5c;
  if (x5c === undefined) {
    throw new StageFailure(
      "SIGNER_CERT_MISSING",
      "Neither the credential's JWS header nor the issuer's DID document (for the signing key) has an x5c, so the signer's certificate (and therefore its place on the trust list) cannot be checked.",
      { headerFields: Object.keys(header) },
    );
  }
  if (!Array.isArray(x5c) || x5c.length === 0 || !x5c.every((c) => typeof c === "string")) {
    throw new StageFailure("CERT_PARSE_FAILED", "The JWS header x5c must be a non-empty array of base64 DER certificates (leaf first).");
  }
  const certs: x509.X509Certificate[] = [];
  for (const [i, b64] of (x5c as string[]).entries()) {
    try {
      certs.push(new x509.X509Certificate(Buffer.from(b64, "base64")));
    } catch (e) {
      throw new StageFailure("CERT_PARSE_FAILED", `x5c[${i}] is not a valid X.509 certificate: ${(e as Error).message}.`, { index: i });
    }
  }
  const leaf = certs[0];

  // b. key match
  const leafThumb = await spkiThumbprint(leaf).catch(() => null);
  if (!leafThumb) {
    fail("keyMatch", "CERT_PARSE_FAILED", `Cannot read the public key of "${leaf.subject}".`);
  } else if (!signingKeyThumbprint) {
    cannot("keyMatch", "The issuer's signing key could not be resolved (see the proof stage), so it cannot be compared with the certificate.");
  } else if (leafThumb !== signingKeyThumbprint) {
    fail(
      "keyMatch",
      "SIGNER_KEY_CERT_MISMATCH",
      `The certificate "${leaf.subject}" is for a different key than the one that signed the credential (certificate key ${leafThumb}, signing key ${signingKeyThumbprint}).`,
    );
  } else {
    ok("keyMatch", `Certificate key matches the signing key (${leafThumb}).`);
  }

  // c. identity binding: SAN URI origin == did:web origin
  const expectedOrigin = didWebOrigin(issuer);
  const sanExt = leaf.getExtension(x509.SubjectAlternativeNameExtension);
  const sanUris = (sanExt?.names.items ?? []).filter((n) => n.type === "url").map((n) => n.value);
  if (!expectedOrigin) {
    fail("identity", "CERT_SUBJECT_MISMATCH", `The issuer ${issuer} is not a did:web, so there is no origin to match against the certificate's SAN URI.`);
  } else {
    const origins = sanUris.map((u) => {
      try {
        return new URL(u).origin;
      } catch {
        return null;
      }
    });
    if (origins.includes(expectedOrigin)) {
      ok("identity", `Certificate SAN URI names ${expectedOrigin}, the origin of ${issuer}.`);
    } else {
      fail(
        "identity",
        "CERT_SUBJECT_MISMATCH",
        sanUris.length
          ? `The certificate names ${sanUris.join(", ")}, but the issuer ${issuer} is ${expectedOrigin}.`
          : `The certificate has no SAN URI; it must name ${expectedOrigin} (the origin of ${issuer}).`,
      );
    }
  }

  // d. chain to an anchor
  let anchors: TrustAnchor[];
  try {
    anchors = await provider.anchors();
  } catch (e) {
    if (!(e instanceof TrustListError)) throw e;
    // The list itself is unusable: the signer's standing cannot be decided either way.
    throw new StageFailure(e.code, `${e.message} The signer's trust-list status cannot be determined.`, {
      trustList: provider.description,
      ...e.detail,
      checksBeforeTrustList: checks,
    }, "indeterminate");
  }
  let built: { chain: x509.X509Certificate[]; anchor: TrustAnchor } | null = null;
  try {
    built = await buildChain(certs, anchors);
    ok("chain", `Chains to trust anchor "${built.anchor.name}" (${built.anchor.cert.subject}).`);
  } catch (e) {
    if (!(e instanceof StageFailure)) throw e;
    checks.push({ check: "chain", ok: false, code: e.code, detail: e.message });
  }

  if (built) {
    // CA constraints for every issuer in the chain.
    for (const issuerCert of built.chain.slice(1)) {
      const bc = issuerCert.getExtension(x509.BasicConstraintsExtension);
      const ku = issuerCert.getExtension(x509.KeyUsagesExtension);
      if (!bc?.ca) {
        fail("caConstraints", "CHAIN_INVALID", `"${issuerCert.subject}" issued a certificate but is not a CA (basicConstraints cA is not true).`);
      } else if (ku && !(ku.usages & x509.KeyUsageFlags.keyCertSign)) {
        fail("caConstraints", "CHAIN_INVALID", `"${issuerCert.subject}" is not allowed to sign certificates (keyUsage lacks keyCertSign).`);
      }
    }
    if (!checks.some((c) => c.check === "caConstraints")) ok("caConstraints", "Every issuer in the chain is a CA allowed to sign certificates.");

    // Validity periods at issuance time (and now, if configured).
    const times: Array<[Date, string]> = [[issuanceTime, "issuance time"]];
    if (config.trustList.checkAtVerificationTime) times.push([now, "verification time"]);
    let validityFailed = false;
    for (const cert of built.chain) {
      for (const [t, label] of times) {
        const p = validityProblem(cert, t, label);
        if (p) {
          fail("validity", p.code, p.detail);
          validityFailed = true;
        }
      }
    }
    if (!validityFailed) ok("validity", `Every certificate in the chain is within its validity period at ${times.map(([, l]) => l).join(" and ")}.`);

    // f. anchor status at issuance time
    const st = statusAt(built.anchor, issuanceTime);
    if (!st) {
      fail("anchorStatus", "SIGNER_ANCHOR_UNTRUSTED_AT_TIME", `Trust anchor "${built.anchor.name}" was not yet on the trust list at ${issuanceTime.toISOString()} (first listed ${built.anchor.statusHistory[0]?.since}).`);
    } else if (st.status !== "trusted") {
      fail("anchorStatus", "SIGNER_ANCHOR_UNTRUSTED_AT_TIME", `Trust anchor "${built.anchor.name}" was "${st.status}" since ${st.since}, so it was not trusted at ${issuanceTime.toISOString()}.`);
    } else {
      ok("anchorStatus", `Trust anchor "${built.anchor.name}" was trusted at ${issuanceTime.toISOString()} (since ${st.since}).`);
    }
  } else {
    cannot("validity", "No chain to a trust anchor, so validity periods were not evaluated along it.");
    cannot("anchorStatus", "No trust anchor reached.");
  }

  // e. leaf usage
  const ku = leaf.getExtension(x509.KeyUsagesExtension);
  const eku = leaf.getExtension(x509.ExtendedKeyUsageExtension);
  const ekus = (eku?.usages ?? []).map(String);
  const usageProblems: string[] = [];
  if (ku && !(ku.usages & x509.KeyUsageFlags.digitalSignature)) usageProblems.push("keyUsage lacks digitalSignature");
  const missing = config.trustList.requiredEku.filter((o) => !ekus.includes(o));
  if (missing.length) usageProblems.push(`extendedKeyUsage lacks ${missing.join(", ")} (has ${ekus.join(", ") || "none"})`);
  if (usageProblems.length) fail("usage", "CERT_USAGE_INVALID", `The certificate "${leaf.subject}" may not sign credentials: ${usageProblems.join("; ")}.`);
  else ok("usage", "Leaf key usage and extended key usage allow document signing.");

  const failures = checks.filter((c) => c.ok === false);
  const summary = {
    leaf: leaf.subject,
    chain: built?.chain.map((c) => c.subject) ?? certs.map((c) => c.subject),
    checks,
  };
  if (failures.length) {
    throw new StageFailure(
      failures[0].code!,
      failures.length === 1 ? failures[0].detail : `${failures.length} certificate checks failed: ${failures.map((f) => f.detail).join(" | ")}`,
      summary,
    );
  }
  if (checks.some((c) => c.ok === null)) {
    throw new StageFailure(
      "SIGNER_CERT_UNVERIFIED",
      checks.filter((c) => c.ok === null).map((c) => c.detail).join(" "),
      summary,
      "indeterminate",
    );
  }
  return {
    anchor: built!.anchor.name,
    anchorSubject: built!.anchor.cert.subject,
    chain: built!.chain.map((c) => c.subject),
    checks,
  };
}
