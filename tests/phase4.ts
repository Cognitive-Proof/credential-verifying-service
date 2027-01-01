/**
 * A selective-disclosure issuer for tests: a P-256 did:web issuer with a certificate from a throwaway CA, its signed
 * status list, a holder with an Ed25519 did:key, and a verifier whose only "network" is that issuer.
 */
import { createHash, webcrypto } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
import { cryptosuite as ecdsaRdfc2019 } from "@digitalbazaar/ecdsa-rdfc-2019-cryptosuite";
import * as sd from "@digitalbazaar/ecdsa-sd-2023-cryptosuite";
import * as Ed25519Multikey from "@digitalbazaar/ed25519-multikey";
import { cryptosuite as eddsaRdfc2022 } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import { createCredential, createList } from "@digitalbazaar/vc-bitstring-status-list";
import jsigs from "jsonld-signatures";
import YAML from "yaml";
import { loadConfig } from "../src/config.js";
import { utopiaRegistries } from "./helpers.js";
import { CredentialVerifier } from "../src/pipeline.js";
import type { FetchLike } from "../src/stages/did.js";
import type { HttpPost } from "../src/stages/authorization.js";
import { derB64, makeLeaf, makeRoot, type KeyPair } from "../scripts/pki.js";

const REPO = resolve(import.meta.dirname, "..");
const FIXTURES = join(REPO, "tests/fixtures");
const V2 = "https://www.w3.org/ns/credentials/v2";
export const NOW = new Date("2026-12-23T00:00:00Z");
export const ISSUER = "did:web:citizens.utopia-world.dev";
export const AUTHORITY = "did:web:citizenship-registry.utopia-world.dev";
export const TYPE = "https://citizens.utopia-world.dev/credentials/CitizenCard/v1";
export const CONTEXT = "https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld";
export const LIST_URL = "https://citizens.utopia-world.dev/status/1";
export const DOMAIN = "id.utopia-world.dev";
export const CHALLENGE = "c-3f1c0c1e";
export const MANDATORY = ["/issuer", "/validFrom", "/validUntil", "/credentialStatus", "/credentialSubject/id"];

const { AssertionProofPurpose, AuthenticationProofPurpose } = jsigs.purposes;
const sha256 = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");
const contexts: Record<string, unknown> = {
  [V2]: JSON.parse(readFileSync(join(REPO, "config/contexts/credentials-v2.jsonld"), "utf8")),
  [CONTEXT]: JSON.parse(readFileSync(join(FIXTURES, "citizen-card-context.jsonld"), "utf8")),
};
/** The wallet's and issuer's own loader. */
const documentLoader = async (url: string) => {
  if (!contexts[url]) throw new Error(`not pinned: ${url}`);
  return { contextUrl: null, documentUrl: url, document: contexts[url] };
};

export async function newHolder() {
  const key = await Ed25519Multikey.generate({});
  const did = `did:key:${key.publicKeyMultibase}`;
  key.id = `${did}#${key.publicKeyMultibase}`;
  key.controller = did;
  return { did, key };
}
export type Holder = Awaited<ReturnType<typeof newHolder>>;

export async function p256Issuer(did = ISSUER) {
  const key = await EcdsaMultikey.generate({ curve: "P-256", id: `${did}#key-1`, controller: did });
  const jwk = await EcdsaMultikey.toJwk({ keyPair: key, secretKey: true });
  delete jwk.key_ops;
  const { d: _d, ext: _ext, ...publicJwk } = jwk;
  const alg = { name: "ECDSA", namedCurve: "P-256" };
  const keys = {
    publicKey: await webcrypto.subtle.importKey("jwk", publicJwk, alg, true, ["verify"]),
    privateKey: await webcrypto.subtle.importKey("jwk", jwk, alg, true, ["sign"]),
  } as unknown as KeyPair;
  return { did, key, keys, publicJwk };
}

export interface Kind {
  did: string;
  type: string;
  vcType: string;
  context: string;
  contextFile: string;
  listUrl: string;
  subject: Record<string, unknown>;
  reveal: string[];
}
/** The Citizen Card, with this repo's own fixture context and shape. */
export const CITIZEN: Kind = {
  did: ISSUER,
  type: TYPE,
  vcType: "CitizenCardCredential",
  context: CONTEXT,
  contextFile: join(FIXTURES, "citizen-card-context.jsonld"),
  listUrl: LIST_URL,
  subject: { citizen_number: "UT-12345678", given_name: "Ada", family_name: "Starling", birth_date: "1990-01-01", portrait: "data:image/jpeg;base64,AAAA" },
  reveal: ["/credentialSubject/citizen_number"],
};

/** An issuer of `kind`. With `config`, `verifier` uses that config file, but still trusts only the test CA. */
export async function makePhase4(kind: Kind = CITIZEN, config?: string) {
  const { did: ISSUER, listUrl: LIST_URL, type: TYPE, context: CONTEXT } = kind;
  const origin = new URL(LIST_URL).origin;
  contexts[CONTEXT] = JSON.parse(readFileSync(kind.contextFile, "utf8"));
  const dir = mkdtempSync(join(tmpdir(), "cvs-phase4-"));
  mkdirSync(join(dir, "entries"));
  const root = await makeRoot("CN=Test Utopia Root");
  writeFileSync(join(dir, "root.pem"), root.cert.toString("pem"));
  writeFileSync(
    join(dir, "entries", "root.yaml"),
    YAML.stringify({ name: "Test Utopia Root", services: [{ cert: "root.pem", status_history: [{ status: "trusted", since: "2025-01-01T00:00:00Z" }] }] }),
  );

  const issuer = await p256Issuer(ISSUER);
  const leaf = await makeLeaf("CN=Citizenship Office", root, { keys: issuer.keys, sanUri: origin });
  const multikey = await issuer.key.export({ publicKey: true, includeContext: false });
  const didDocument: Record<string, any> = {
    "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1", "https://w3id.org/security/jwk/v1"],
    id: ISSUER,
    verificationMethod: [
      multikey,
      { id: `${ISSUER}#key-1-x509`, type: "JsonWebKey", controller: ISSUER, publicKeyJwk: { ...issuer.publicJwk, x5c: [derB64(leaf.cert), derB64(root.cert)] } },
    ],
    assertionMethod: [`${ISSUER}#key-1`],
  };

  const shapeFile = join(FIXTURES, "citizen-card-presentation.ttl");
  const contextFile = join(FIXTURES, "citizen-card-context.jsonld");
  const configPath = join(dir, "verifier.yaml");
  writeFileSync(
    configPath,
    YAML.stringify({
      trqp: { registries: [{ authority: AUTHORITY, endpoint: "https://citizenship-registry.utopia-world.dev" }] },
      trustList: { mode: "mock", mock: { entries: join(dir, "entries"), baseDir: dir } },
      proof: { acceptedProofTypes: ["DataIntegrityProof"], acceptedCryptosuites: ["ecdsa-sd-2023"] },
      status: { timeoutMs: 200 },
      contexts: [{ url: V2, file: join(REPO, "config/contexts/credentials-v2.jsonld"), sha256: sha256(join(REPO, "config/contexts/credentials-v2.jsonld")) }],
      credentialTypes: [
        {
          id: TYPE,
          name: "Citizen Card",
          authority: AUTHORITY,
          vcType: "CitizenCardCredential",
          typeIri: "https://citizens.utopia-world.dev/vocab/CitizenCardCredential",
          context: { url: CONTEXT, file: contextFile, sha256: sha256(contextFile) },
          shape: { file: shapeFile, sha256: sha256(shapeFile), shapeIri: "https://citizens.utopia-world.dev/vocab/CitizenCardPresentationShape" },
          trqp: { action: "issue", resource: TYPE },
          requireStatus: true,
        },
      ],
    }),
  );

  /** The issuer's list with these indexes set. */
  const statusList = async (revoked: number[] = [], o: { mutate?: (c: any) => void; length?: number; signer?: any; suite?: "eddsa" | "ecdsa" } = {}) => {
    const bits = await createList({ length: o.length ?? 131072 });
    for (const i of revoked) bits.setStatus(i, true);
    const credential = { ...(await createCredential({ id: LIST_URL, list: bits, statusPurpose: "revocation", context: [V2] })), issuer: ISSUER, validFrom: "2026-12-22T00:00:00Z" };
    o.mutate?.(credential);
    const cryptosuite = o.suite === "eddsa" ? eddsaRdfc2022 : ecdsaRdfc2019;
    return jsigs.sign(credential, { suite: new DataIntegrityProof({ signer: o.signer ?? issuer.key.signer(), cryptosuite }), purpose: new AssertionProofPurpose(), documentLoader });
  };

  const issue = async (holder: string, o: { mutate?: (c: any) => void; mandatory?: string[]; signer?: any } = {}) => {
    const card: Record<string, any> = {
      "@context": [V2, CONTEXT],
      type: ["VerifiableCredential", kind.vcType],
      issuer: ISSUER,
      validFrom: "2026-12-22T00:00:00Z",
      validUntil: "2031-12-22T00:00:00Z",
      credentialStatus: { id: `${LIST_URL}#4711`, type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "4711", statusListCredential: LIST_URL },
      credentialSubject: { id: holder, ...kind.subject },
    };
    o.mutate?.(card);
    return jsigs.sign(card, {
      suite: new DataIntegrityProof({ signer: o.signer ?? issuer.key.signer(), cryptosuite: sd.createSignCryptosuite({ mandatoryPointers: o.mandatory ?? MANDATORY }) }),
      purpose: new AssertionProofPurpose(),
      documentLoader,
    });
  };
  const derive = (base: any, reveal = kind.reveal) =>
    jsigs.derive(base, {
      suite: new DataIntegrityProof({ cryptosuite: sd.createDiscloseCryptosuite({ selectivePointers: reveal }) }),
      purpose: new AssertionProofPurpose(),
      documentLoader,
    });

  /** What the "network" serves. Replace entries per test. */
  const web: Record<string, () => Promise<Response>> = {
    [`${origin}/.well-known/did.json`]: async () => Response.json(didDocument),
    [LIST_URL]: async () => Response.json(await statusList()),
  };
  const fetched: string[] = [];
  const fetch: FetchLike = async (url) => {
    fetched.push(url);
    if (!web[url]) throw new Error("ENOTFOUND");
    return web[url]() as any;
  };
  const httpPost: HttpPost = async (_url, body: any) => ({ status: 200, json: { ...body, authorized: true } });
  const own = new CredentialVerifier(loadConfig(configPath), { fetch, httpPost });
  const utopia = config ? loadConfig(config) : null;
  const verifier = utopia ? new CredentialVerifier(utopia, { fetch, httpPost, trustList: own.trustList, registries: utopiaRegistries(utopia) }) : own;
  return { issuer, didDocument, statusList, issue, derive, web, fetched, verifier };
}

export async function present(
  holder: Holder,
  credentials: any[],
  o: { challenge?: string; domain?: string | string[]; mutate?: (vp: any) => void; purpose?: any; proof?: Record<string, unknown> } = {},
) {
  const vp: Record<string, any> = { "@context": [V2], type: ["VerifiablePresentation"], holder: holder.did };
  if (credentials.length) vp.verifiableCredential = credentials;
  o.mutate?.(vp);
  const suite = new DataIntegrityProof({ signer: holder.key.signer(), cryptosuite: eddsaRdfc2022 });
  const purpose = o.purpose ?? new AuthenticationProofPurpose({ challenge: o.challenge ?? CHALLENGE, domain: "placeholder" });
  if (!o.purpose) purpose.domain = o.domain ?? DOMAIN;
  if (o.proof) suite.proof = { "@context": V2, ...o.proof };
  return jsigs.sign(vp, { suite, purpose, documentLoader });
}
