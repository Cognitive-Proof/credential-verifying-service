/**
 * Stage 6: has the issuer revoked (or suspended) this credential? W3C Bitstring Status List v1.0.
 *
 * The list is itself a credential: it is fetched only from the issuer's own did:web origin, and must be signed by a
 * key the issuer's DID document lists for assertion. "Could not find out" is `indeterminate`, never a pass.
 */
import { promisify } from "node:util";
import { gunzip } from "node:zlib";
import type { CredentialTypeConfig, VerifierConfig } from "../config.js";
import { FetchProblem, fetchLimited } from "../net.js";
import { StageFailure } from "../report.js";
import { assertPlainJsonLd, isDataIntegrity, verifyDataIntegrity } from "./dataintegrity.js";
import { didWebOrigin, selectVerificationMethod, type DidDocument, type FetchLike } from "./did.js";
import { issuerOf, parseCredentialLd, type ParsedCredential } from "./identify.js";

const unzip = promisify(gunzip);

/** The specification's minimum list (131,072 entries): anything shorter weakens the holder's privacy. */
const MIN_LIST_BYTES = 16 * 1024;
const LIST_CRYPTOSUITES = ["eddsa-rdfc-2022", "ecdsa-rdfc-2019"];
const SET_CODES: Record<string, [code: string, word: string]> = {
  revocation: ["CREDENTIAL_REVOKED", "revoked"],
  suspension: ["CREDENTIAL_SUSPENDED", "suspended"],
};

export interface StatusOutcome {
  checked: Array<{ purpose: string; list: string; index: number }>;
  warnings: string[];
}

const list = (v: unknown): any[] => (v === undefined ? [] : Array.isArray(v) ? v : [v]);

export async function checkStatus(
  config: VerifierConfig,
  type: CredentialTypeConfig,
  parsed: ParsedCredential,
  didDocument: DidDocument,
  fetchImpl: FetchLike,
  now: Date,
): Promise<StatusOutcome> {
  const entries = list(parsed.credential.credentialStatus);
  const out: StatusOutcome = { checked: [], warnings: [] };
  if (type.requireStatus && !entries.some((e) => e?.type === "BitstringStatusListEntry" && e.statusPurpose === "revocation")) {
    throw new StageFailure("STATUS_MISSING", `A ${type.name} must carry a revocation status, and this one shows none.`);
  }
  const lists = new Map<string, Promise<ListCredential>>();
  for (const entry of entries) {
    if (entry?.type !== "BitstringStatusListEntry") {
      throw new StageFailure("STATUS_TYPE_UNSUPPORTED", `credentialStatus type ${JSON.stringify(entry?.type)} is not supported, so the status is unknown.`, {}, "indeterminate");
    }
    const purpose = entry.statusPurpose;
    if (typeof purpose !== "string" || !Object.hasOwn(SET_CODES, purpose)) {
      out.warnings.push(`credentialStatus with purpose ${JSON.stringify(purpose)} was not checked.`);
      continue;
    }
    if (entry.statusSize !== undefined && entry.statusSize !== 1) {
      throw new StageFailure("STATUS_TYPE_UNSUPPORTED", "Only 1-bit status entries are supported, so the status is unknown.", {}, "indeterminate");
    }
    const index = /^(0|[1-9][0-9]{0,14})$/.test(String(entry.statusListIndex)) ? Number(entry.statusListIndex) : null;
    if (index === null) {
      throw new StageFailure("STATUS_ENTRY_INVALID", `statusListIndex ${JSON.stringify(entry.statusListIndex)} is not a non-negative integer.`);
    }
    const url = listUrl(entry.statusListCredential, parsed.issuer!);
    if (!lists.has(url)) lists.set(url, loadList(config, url, parsed.issuer!, didDocument, fetchImpl, now));
    const loaded = await lists.get(url)!;
    if (!loaded.purposes.includes(purpose)) {
      throw new StageFailure("STATUS_LIST_INVALID", `The status list ${url} is for ${loaded.purposes.join(", ")}, not ${purpose}.`, { url });
    }
    if (index >= loaded.bits.length * 8) {
      throw new StageFailure("STATUS_LIST_INVALID", `Index ${index} is outside the status list ${url} (${loaded.bits.length * 8} entries).`, { url, index });
    }
    // Index 0 is the most significant bit of the first byte.
    if ((loaded.bits[index >> 3] >> (7 - (index & 7))) & 1) {
      const [code, word] = SET_CODES[purpose];
      throw new StageFailure(code, `The issuer has ${word} this credential.`, { statusListCredential: url, statusListIndex: index });
    }
    out.checked.push({ purpose, list: url, index });
  }
  return out;
}

/** The URL comes from the credential, so it may only point at the issuer's own HTTPS origin. */
function listUrl(value: unknown, issuer: string): string {
  const origin = didWebOrigin(issuer);
  let url: URL | null = null;
  try {
    url = new URL(String(value));
  } catch {
    // refused below
  }
  if (!url || !origin || url.protocol !== "https:" || url.origin !== origin || url.username || url.password) {
    throw new StageFailure(
      "STATUS_URL_NOT_ALLOWED",
      `The status list ${JSON.stringify(value)} is not an https URL on the issuer's host${origin ? ` (${origin})` : ""}.`,
      { statusListCredential: value ?? null, issuer },
    );
  }
  url.hash = "";
  return url.href;
}

interface ListCredential {
  purposes: string[];
  bits: Buffer;
}

async function loadList(
  config: VerifierConfig,
  url: string,
  issuer: string,
  didDocument: DidDocument,
  fetchImpl: FetchLike,
  now: Date,
): Promise<ListCredential> {
  const unavailable = (why: string) =>
    new StageFailure("STATUS_LIST_UNAVAILABLE", `The status list ${url} could not be read (${why}). The credential's status is unknown.`, { url }, "indeterminate");
  const invalid = (why: string, detail: Record<string, unknown> = {}) =>
    new StageFailure("STATUS_LIST_INVALID", `The status list ${url} cannot be trusted: ${why}`, { url, ...detail });

  let doc: Record<string, any>;
  try {
    const text = await fetchLimited(fetchImpl, url, {
      timeoutMs: config.status.timeoutMs,
      maxBytes: config.status.maxResponseBytes,
      accept: "application/vc, application/ld+json, application/json",
    });
    doc = JSON.parse(text);
  } catch (e) {
    throw unavailable(e instanceof FetchProblem ? e.message : "not JSON");
  }

  let parsed: ParsedCredential;
  try {
    parsed = parseCredentialLd(doc);
  } catch (e) {
    throw invalid((e as Error).message);
  }
  if (issuerOf(doc) !== issuer) throw invalid(`it is issued by ${issuerOf(doc)}, not by the credential's issuer ${issuer}.`);
  if (!list(doc.type).includes("BitstringStatusListCredential")) throw invalid("it is not a BitstringStatusListCredential.");
  if (doc.id !== undefined && doc.id !== url) throw invalid(`its id is ${JSON.stringify(doc.id)}.`);

  // Signature, by one of the issuer's assertion keys.
  const proof = parsed.proof!;
  try {
    if (!isDataIntegrity(proof) || proof.proofPurpose !== "assertionMethod") {
      throw new StageFailure("ALG_NOT_ACCEPTED", "It needs a DataIntegrityProof with purpose assertionMethod.");
    }
    assertPlainJsonLd(doc);
    const key = selectVerificationMethod(didDocument, issuer, proof.verificationMethod, "assertionMethod");
    await verifyDataIntegrity(config, {
      document: doc,
      proof,
      controller: issuer,
      key,
      acceptedCryptosuites: LIST_CRYPTOSUITES,
      purpose: "assertionMethod",
      now,
    });
  } catch (e) {
    if (e instanceof StageFailure) throw invalid(e.message, { reason: e.code, ...e.detail });
    throw e;
  }

  const skew = config.proof.clockSkewSeconds * 1000;
  for (const [field, ok] of [
    ["validFrom", (t: number) => t <= now.getTime() + skew],
    ["validUntil", (t: number) => t >= now.getTime() - skew],
  ] as const) {
    if (doc[field] !== undefined && !ok(Date.parse(String(doc[field])))) {
      throw unavailable(`it is outside its validity period: ${field} ${String(doc[field])}`);
    }
  }

  const subject = doc.credentialSubject;
  if (subject?.type !== "BitstringStatusList" || typeof subject.encodedList !== "string") throw invalid("it has no BitstringStatusList.");
  if (subject.statusSize !== undefined && subject.statusSize !== 1) throw invalid("only 1-bit lists are supported.");
  if (!/^u[A-Za-z0-9_-]+$/.test(subject.encodedList)) throw invalid("encodedList is not multibase base64url.");
  let bits: Buffer;
  try {
    bits = await unzip(Buffer.from(subject.encodedList.slice(1), "base64url"), { maxOutputLength: config.status.maxListBytes });
  } catch (e) {
    if ((e as any)?.code === "ERR_BUFFER_TOO_LARGE") throw unavailable(`it decompresses to more than ${config.status.maxListBytes} bytes`);
    throw invalid(`encodedList does not decompress: ${(e as Error).message}.`);
  }
  if (bits.length < MIN_LIST_BYTES) throw invalid(`it has ${bits.length * 8} entries; the minimum is ${MIN_LIST_BYTES * 8}.`);
  return { purposes: list(subject.statusPurpose).map(String), bits };
}
