/**
 * JSON-LD credentials with an embedded Linked Data proof: a real AUTRA membership card (Credo,
 * Ed25519Signature2018, issued over DIDComm v2 by autra.utopia-world.dev) checked with the Utopia config,
 * offline: the DID document is static and TRQP is stubbed.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { CredentialVerifier } from "../src/pipeline.js";
import type { HttpPost } from "../src/stages/authorization.js";
import { utopiaRegistries } from "./helpers.js";

const REPO = resolve(import.meta.dirname, "..");
const ISSUER = "did:web:autra.utopia-world.dev";
const card = (): Record<string, any> => JSON.parse(readFileSync(resolve(REPO, "tests/fixtures/autra-card.json"), "utf8"));
const didDoc = (): Record<string, any> => JSON.parse(readFileSync(resolve(REPO, "tests/fixtures/autra-did.json"), "utf8"));
const NOW = new Date("2026-12-23T00:00:00Z");

const authorized: HttpPost = async (_url, body: any) => ({
  status: 200,
  json: { ...body, authorized: true, time_evaluated: NOW.toISOString(), evidence: ["grant:test"] },
});

function verifier(doc = didDoc(), httpPost: HttpPost = authorized) {
  const config = loadConfig(resolve(REPO, "config/verifier.utopia.yaml"));
  config.proof.didDocuments = { [ISSUER]: doc };
  return new CredentialVerifier(config, { registries: utopiaRegistries(config), httpPost, fetch: (() => Promise.reject(new Error("no network in tests"))) as any });
}

describe("JSON-LD credential (AUTRA membership card)", () => {
  it("verifies every stage", async () => {
    const r = await verifier().verify({ credential: card() }, { now: NOW });
    expect(r.errors).toEqual([]);
    expect(r.verified).toBe(true);
    expect(r.credentialType).toBe("https://autra.utopia-world.dev/credentials/AUTRAMembership/v1");
    expect(r.timeSource).toBe("issuanceDate");
    expect(r.stages.proof.detail).toMatchObject({ verificationMethod: `${ISSUER}#key-1`, alg: "Ed25519Signature2018" });
    expect(r.stages.trustList.message).toContain("Utopia CAWG Identity Root CA G1");
  });

  it("asks TRQP about the issuer, the type and the issuance time", async () => {
    let asked: any;
    const spy: HttpPost = async (url, body) => ((asked = { url, body }), authorized(url, body, 0));
    await verifier(didDoc(), spy).verify({ credential: card() }, { now: NOW });
    expect(asked.url).toBe("https://performers-registry.utopia-world.dev/authorization");
    expect(asked.body).toMatchObject({
      entity_id: ISSUER,
      authority_id: "did:web:performers-registry.utopia-world.dev",
      action: "issue",
      resource: "https://autra.utopia-world.dev/credentials/AUTRAMembership/v1",
      context: { time: card().issuanceDate },
    });
  });

  it("rejects an altered credential", async () => {
    const c = card();
    c.credentialSubject.membership_status = "expelled";
    const r = await verifier().verify({ credential: c }, { now: NOW });
    expect(r.verified).toBe(false);
    expect(r.stages.proof.code).toBe("SIGNATURE_INVALID");
  });

  it("rejects an altered proof date", async () => {
    const c = card();
    c.proof.created = "2020-01-01T00:00:00Z";
    expect((await verifier().verify({ credential: c }, { now: NOW })).stages.proof.code).toBe("SIGNATURE_INVALID");
  });

  it("refuses a proof type it doesn't accept", async () => {
    const c = card();
    c.proof.type = "BbsBlsSignature2020";
    expect((await verifier().verify({ credential: c }, { now: NOW })).stages.proof.code).toBe("ALG_NOT_ACCEPTED");
  });

  it("refuses a key that isn't an assertion method", async () => {
    const doc = didDoc();
    doc.assertionMethod = doc.assertionMethod.filter((m: string) => !m.endsWith("#key-1"));
    expect((await verifier(doc).verify({ credential: card() }, { now: NOW })).stages.proof.code).toBe("KEY_NOT_AUTHORIZED_FOR_ASSERTION");
  });

  it("refuses a proof by another DID's key", async () => {
    const c = card();
    c.proof.verificationMethod = "did:web:elsewhere.example#key-1";
    expect((await verifier().verify({ credential: c }, { now: NOW })).stages.proof.code).toBe("KID_NOT_ISSUER");
  });

  it("refuses a context that isn't pinned", async () => {
    const c = card();
    c["@context"] = [...c["@context"], "https://evil.example/context.jsonld"];
    const r = await verifier().verify({ credential: c }, { now: NOW });
    expect(r.verified).toBe(false);
    expect(r.stages.conformance.code).toBe("CONTEXT_NOT_ALLOWED");
  });

  it("reports VC 1.1 expirationDate", async () => {
    const r = await verifier().verify({ credential: card() }, { now: new Date("2028-01-01T00:00:00Z") });
    expect(r.stages.validity.code).toBe("CREDENTIAL_EXPIRED");
  });

  it("needs the certificate on the signing key in the DID document", async () => {
    const doc = didDoc();
    for (const vm of doc.verificationMethod) delete vm.publicKeyJwk?.x5c;
    expect((await verifier(doc).verify({ credential: card() }, { now: NOW })).stages.trustList.code).toBe("SIGNER_CERT_MISSING");
  });

  it("refuses a credential with no proof", async () => {
    const c = card();
    delete c.proof;
    expect((await verifier().verify({ credential: c }, { now: NOW })).stages.identify.code).toBe("MALFORMED_CREDENTIAL");
  });
});
