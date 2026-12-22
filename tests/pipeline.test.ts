import request from "supertest";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { ConfigError, loadConfig } from "../src/config.js";
import { createApp } from "../src/http.js";
import { CredentialVerifier } from "../src/pipeline.js";
import { renderText, type VerificationReport } from "../src/report.js";
import { derB64, edKeys, makeLeaf, professionalLicence, signVcJwt } from "../scripts/pki.js";
import { ISSUER, NOW, makeEnv, type Env } from "./helpers.js";

let env: Env;
beforeAll(async () => {
  env = await makeEnv();
});
afterAll(async () => {
  await env.close();
});

const verify = (jwt: string, issuanceTime?: string, verifier = env.verifier) => verifier.verify({ jwt, issuanceTime }, { now: NOW });

function failedOnly(r: VerificationReport) {
  return Object.fromEntries(Object.entries(r.stages).filter(([, s]) => s.status !== "pass").map(([k, s]) => [k, s.code]));
}

describe("happy path", () => {
  test("a valid credential passes every stage", async () => {
    const r = await verify(await env.sign());
    expect(failedOnly(r)).toEqual({});
    expect(r.verified).toBe(true);
    expect(r.timeSource).toBe("validFrom");
    expect(renderText(r)).toContain("VERIFIED");
  });
});

describe("identify", () => {
  test("malformed JWT: identify fails, dependent stages are skipped with a reason", async () => {
    const r = await verify("not-a-jwt");
    expect(r.stages.identify).toMatchObject({ status: "fail", code: "MALFORMED_CREDENTIAL" });
    for (const s of ["proof", "authorization", "conformance", "trustList", "validity"] as const) {
      expect(r.stages[s].status).toBe("skipped");
      expect(r.stages[s].detail).toEqual({ dependsOn: ["identify"] });
    }
    expect(r.errors.map((e) => e.stage)).toEqual(["identify"]);
  });

  test("unknown credential type: proof and certificate still run, TRQP and SHACL skipped", async () => {
    const cred = professionalLicence(ISSUER, { type: ["VerifiableCredential", "DrivingLicence"] });
    const r = await verify(await env.sign(cred));
    expect(r.stages.identify.code).toBe("UNKNOWN_CREDENTIAL_TYPE");
    expect(r.stages.proof.status).toBe("pass");
    expect(r.stages.trustList.status).toBe("pass");
    expect(r.stages.authorization.status).toBe("skipped");
    expect(r.stages.conformance.status).toBe("skipped");
  });

  test("known type with an unconfigured context version", async () => {
    const cred = professionalLicence(ISSUER, {
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://org.example/contexts/ProfessionalLicence/v2.jsonld"],
    });
    const r = await verify(await env.sign(cred));
    expect(r.stages.identify.code).toBe("CONTEXT_MISMATCH");
    expect(r.stages.identify.detail?.expectedOneOf).toEqual(["https://org.example/contexts/ProfessionalLicence/v1.jsonld"]);
  });
});

describe("proof", () => {
  test("tampered payload", async () => {
    const [h, , s] = (await env.sign()).split(".");
    const forged = Buffer.from(JSON.stringify(professionalLicence(ISSUER, {}, { licenceClass: "Associate" }))).toString("base64url");
    const r = await verify(`${h}.${forged}.${s}`);
    expect(r.stages.proof).toMatchObject({ status: "fail", code: "SIGNATURE_INVALID" });
    // The certificate still matches the DID key, so only the proof fails.
    expect(r.stages.trustList.status).toBe("pass");
  });

  test("signed with a key that is not the issuer's", async () => {
    const other = await edKeys();
    const r = await verify(await env.sign(undefined, {}, other.privateKey));
    expect(r.stages.proof.code).toBe("SIGNATURE_INVALID");
  });

  test("alg none / unaccepted alg", async () => {
    const jwt = await env.sign();
    const [, p, s] = jwt.split(".");
    const none = Buffer.from(JSON.stringify({ alg: "none", kid: `${ISSUER}#key-1` })).toString("base64url");
    expect((await verify(`${none}.${p}.`)).stages.proof.code).toBe("ALG_NOT_ACCEPTED");
    const hs = Buffer.from(JSON.stringify({ alg: "HS256", kid: `${ISSUER}#key-1` })).toString("base64url");
    expect((await verify(`${hs}.${p}.${s}`)).stages.proof.code).toBe("ALG_NOT_ACCEPTED");
  });

  test("kid that does not exist in the DID document", async () => {
    const r = await verify(await env.sign(undefined, { kid: `${ISSUER}#key-9` }));
    expect(r.stages.proof.code).toBe("VERIFICATION_METHOD_NOT_FOUND");
    // No resolved key, so the certificate key match cannot run: indeterminate, not pass.
    expect(r.stages.trustList).toMatchObject({ status: "indeterminate", code: "SIGNER_CERT_UNVERIFIED" });
  });

  test("kid belonging to a different DID", async () => {
    const r = await verify(await env.sign(undefined, { kid: "did:web:other.example#key-1" }));
    expect(r.stages.proof.code).toBe("KID_NOT_ISSUER");
  });

  test("unresolvable did:web issuer (network)", async () => {
    const v = new CredentialVerifier(env.verifier.config, {
      fetch: async () => ({ ok: false, status: 404, text: async () => "" }),
      trustList: env.verifier.trustList,
    });
    const cred = professionalLicence("did:web:unknown.example");
    const r = await verify(await env.sign(cred, { kid: "did:web:unknown.example#key-1" }), undefined, v);
    expect(r.stages.proof).toMatchObject({ code: "DID_RESOLUTION_FAILED" });
    expect(r.stages.proof.message).toContain("HTTP 404");
    expect(r.stages.proof.detail?.url).toBe("https://unknown.example/.well-known/did.json");
  });

  test("JWT iss disagrees with credential issuer", async () => {
    const r = await verify(await env.sign(undefined, { iss: "did:web:evil.example" }));
    expect(r.stages.proof.code).toBe("ISSUER_MISMATCH");
  });
});

describe("authorization (TRQP, historical)", () => {
  // Framework §5.1: authorized Jan 1, revoked effective Jul 1.
  const table: Array<[string, boolean, string?]> = [
    ["2025-12-15T00:00:00Z", false, "not_yet_granted"],
    ["2026-02-01T00:00:00Z", true],
    ["2026-05-01T00:00:00Z", true],
    ["2026-07-01T00:00:00Z", false, "revoked"],
    ["2026-08-01T00:00:00Z", false, "revoked"],
  ];
  test.each(table)("issued %s -> authorized=%s", async (time, authorized, reason) => {
    const r = await verify(await env.sign(), time);
    expect(r.timeSource).toBe("issuanceTime (upstream)");
    if (authorized) {
      expect(r.stages.authorization.status).toBe("pass");
    } else {
      expect(r.stages.authorization).toMatchObject({ status: "fail", code: "ISSUER_NOT_AUTHORIZED" });
      expect(r.stages.authorization.detail).toMatchObject({ reason, queriedTime: new Date(time).toISOString() });
      expect(r.stages.authorization.detail?.evidence).toContain("grant:g-member-1");
    }
  });

  test("the failure message says who, what, when and why", async () => {
    const r = await verify(await env.sign(), "2026-08-01T00:00:00Z");
    expect(r.stages.authorization.message).toBe(
      "did:web:member.example was not authorized by did:web:org.example to issue Professional Licence (https://org.example/credentials/ProfessionalLicence/v1) at 2026-08-01T00:00:00.000Z: the issuer's grant had been revoked by that time.",
    );
  });

  test("issuer with no grant", async () => {
    const v = new CredentialVerifier(env.verifier.config, {
      fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ id: "did:web:stranger.example", verificationMethod: [], assertionMethod: [] }) }),
      trustList: env.verifier.trustList,
    });
    const cred = professionalLicence("did:web:stranger.example");
    const r = await verify(await env.sign(cred, { kid: "did:web:stranger.example#key-1" }), undefined, v);
    expect(r.stages.authorization.detail?.reason).toBe("no_matching_policy");
  });

  test("registry unreachable is indeterminate, not a denial", async () => {
    const path = env.writeConfig("unreachable.yaml", "http://127.0.0.1:9");
    const v = new CredentialVerifier(loadConfig(path), { trustList: env.verifier.trustList });
    const r = await verify(await env.sign(), undefined, v);
    expect(r.stages.authorization).toMatchObject({ status: "indeterminate", code: "TRQP_UNREACHABLE" });
    expect(r.verified).toBe(false);
  });

  test("invalid issuanceTime from upstream", async () => {
    const r = await verify(await env.sign(), "yesterday");
    expect(r.stages.authorization.code).toBe("INVALID_ISSUANCE_TIME");
    expect(r.stages.trustList.code).toBe("INVALID_ISSUANCE_TIME");
  });
});

describe("conformance (SHACL)", () => {
  test("value outside sh:in", async () => {
    const r = await verify(await env.sign(professionalLicence(ISSUER, {}, { licenceClass: "Master" })));
    expect(r.stages.conformance).toMatchObject({ status: "fail", code: "SHACL_VIOLATION" });
    const v = (r.stages.conformance.detail?.violations as any[])[0];
    expect(v.message).toBe('credentialSubject.licenceClass: "Master" is not one of Professional, Associate, Student');
    expect(v.constraint).toBe("InConstraintComponent");
  });

  test("missing required property and pattern mismatch, reported together", async () => {
    const cred = professionalLicence(ISSUER, {}, { licenceClass: undefined, licenceNumber: "12345" });
    const r = await verify(await env.sign(cred));
    const msgs = (r.stages.conformance.detail?.violations as any[]).map((v) => v.message).sort();
    expect(msgs).toEqual([
      'credentialSubject.licenceNumber: "12345" does not match the pattern ^[A-Z]{2}-[0-9]{6}$',
      "credentialSubject.licenceClass: is required but missing",
    ].sort());
  });

  test("missing credentialSubject", async () => {
    const cred: any = professionalLicence(ISSUER);
    delete cred.credentialSubject;
    const r = await verify(await env.sign(cred));
    expect((r.stages.conformance.detail?.violations as any[])[0].message).toBe("credentialSubject: is required but missing");
  });

  test("an unpinned extra context is refused, never fetched", async () => {
    const cred = professionalLicence(ISSUER, {
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://org.example/contexts/ProfessionalLicence/v1.jsonld",
        "https://attacker.example/ctx.jsonld",
      ],
    });
    const r = await verify(await env.sign(cred));
    expect(r.stages.conformance.code).toBe("CONTEXT_NOT_ALLOWED");
    expect(r.stages.conformance.detail?.refused).toEqual(["https://attacker.example/ctx.jsonld"]);
  });
});

describe("signer certificate and trust list", () => {
  test("no x5c", async () => {
    const jwt = await signVcJwt(professionalLicence(ISSUER), env.leaf.keys.privateKey, { kid: `${ISSUER}#key-1` });
    const r = await verify(jwt);
    expect(r.stages.trustList).toMatchObject({ status: "fail", code: "SIGNER_CERT_MISSING" });
    expect(r.stages.proof.status).toBe("pass");
  });

  test("x5c certificate for a different key", async () => {
    const otherLeaf = await makeLeaf("CN=Member Example Agent, O=Member Example", env.ica);
    const r = await verify(await env.sign(undefined, { x5c: [derB64(otherLeaf.cert), derB64(env.ica.cert)] }));
    expect(r.stages.trustList.code).toBe("SIGNER_KEY_CERT_MISMATCH");
    expect(r.stages.trustList.message).toMatch(/different key/);
  });

  test("certificate names a different origin", async () => {
    const leaf = await makeLeaf("CN=Other Agent", env.ica, { keys: env.leaf.keys, sanUri: "https://other.example" });
    const r = await verify(await env.sign(undefined, { x5c: [derB64(leaf.cert), derB64(env.ica.cert)] }));
    expect(r.stages.trustList.code).toBe("CERT_SUBJECT_MISMATCH");
    expect(r.stages.trustList.message).toBe("The certificate names https://other.example, but the issuer did:web:member.example is https://member.example.");
  });

  test("chain to an unlisted root", async () => {
    const leaf = await makeLeaf("CN=Member Example Agent", env.rogueRoot, { keys: env.leaf.keys });
    const r = await verify(await env.sign(undefined, { x5c: [derB64(leaf.cert)] }));
    expect(r.stages.trustList.code).toBe("SIGNER_NOT_ON_TRUST_LIST");
    expect(r.stages.trustList.message).toContain('issued by "CN=Rogue Root"');
  });

  test("intermediate missing from x5c", async () => {
    const r = await verify(await env.sign(undefined, { x5c: [derB64(env.leaf.cert)] }));
    expect(r.stages.trustList.code).toBe("SIGNER_NOT_ON_TRUST_LIST");
    expect(r.stages.trustList.message).toContain("neither on the trust list nor included in x5c");
  });

  test("missing documentSigning EKU", async () => {
    const leaf = await makeLeaf("CN=Member Example Agent", env.ica, { keys: env.leaf.keys, eku: ["1.3.6.1.5.5.7.3.4"] });
    const r = await verify(await env.sign(undefined, { x5c: [derB64(leaf.cert), derB64(env.ica.cert)] }));
    expect(r.stages.trustList.code).toBe("CERT_USAGE_INVALID");
    expect(r.stages.trustList.message).toContain("1.3.6.1.5.5.7.3.36");
  });

  test("leaf expired at verification time", async () => {
    const leaf = await makeLeaf("CN=Member Example Agent", env.ica, { keys: env.leaf.keys, notAfter: new Date("2026-10-01T00:00:00Z") });
    const r = await verify(await env.sign(undefined, { x5c: [derB64(leaf.cert), derB64(env.ica.cert)] }));
    expect(r.stages.trustList.code).toBe("CERT_EXPIRED");
    expect(r.stages.trustList.message).toContain("verification time");
  });

  test("anchor removed from the trust list before issuance", async () => {
    const leaf = await makeLeaf("CN=Member Example Agent", env.oldRoot, { keys: env.leaf.keys });
    const r = await verify(await env.sign(undefined, { x5c: [derB64(leaf.cert)] }));
    expect(r.stages.trustList.code).toBe("SIGNER_ANCHOR_UNTRUSTED_AT_TIME");
    expect(r.stages.trustList.message).toContain('"untrusted" since 2026-03-01');
  });

  test("anchor trusted at an earlier issuance time", async () => {
    const leaf = await makeLeaf("CN=Member Example Agent", env.oldRoot, { keys: env.leaf.keys });
    const r = await verify(await env.sign(undefined, { x5c: [derB64(leaf.cert)] }), "2026-02-01T00:00:00Z");
    expect(r.stages.trustList.status).toBe("pass");
  });

  test("several certificate problems are all listed", async () => {
    const leaf = await makeLeaf("CN=Bad", env.ica, { sanUri: "https://other.example", eku: [] });
    const r = await verify(await env.sign(undefined, { x5c: [derB64(leaf.cert), derB64(env.ica.cert)] }));
    const failed = (r.stages.trustList.detail?.checks as any[]).filter((c) => c.ok === false).map((c) => c.code);
    expect(failed).toEqual(["SIGNER_KEY_CERT_MISMATCH", "CERT_SUBJECT_MISMATCH", "CERT_USAGE_INVALID"]);
  });
});

describe("validity", () => {
  test("expired credential", async () => {
    const r = await verify(await env.sign(professionalLicence(ISSUER, { validUntil: "2026-09-01T00:00:00Z" })));
    expect(r.stages.validity.code).toBe("CREDENTIAL_EXPIRED");
  });

  test("a status list off the issuer's host is refused", async () => {
    const r = await verify(
      await env.sign(professionalLicence(ISSUER, { credentialStatus: { type: "BitstringStatusListEntry", statusListCredential: "https://x", statusListIndex: "1", statusPurpose: "revocation" } })),
    );
    expect(r.stages.status).toMatchObject({ status: "fail", code: "STATUS_URL_NOT_ALLOWED" });
  });
});

describe("failFast", () => {
  test("stops after the first failure", async () => {
    const r = await env.verifier.verify({ jwt: await env.sign(professionalLicence(ISSUER, {}, { licenceClass: "Master" })), issuanceTime: "2026-08-01T00:00:00Z" }, { now: NOW, failFast: true });
    expect(r.stages.authorization.code).toBe("ISSUER_NOT_AUTHORIZED");
    expect(r.stages.conformance.code).toBe("FAIL_FAST");
  });
});

describe("HTTP", () => {
  test("POST /verify returns the report", async () => {
    const app = createApp(env.verifier);
    const ok = await request(app).post("/verify").send({ jwt: await env.sign() });
    expect(ok.status).toBe(200);
    expect(ok.body.stages.identify.status).toBe("pass");
    const bad = await request(app).post("/verify").send({ token: "x" });
    expect(bad.status).toBe(400);
    const types = await request(app).get("/credential-types");
    expect(types.body[0].id).toBe("https://org.example/credentials/ProfessionalLicence/v1");
  });
});

describe("config", () => {
  test("a changed shape file fails startup with the digest mismatch", () => {
    const path = env.writeConfig("bad-digest.yaml", env.trqpUrl, (c) => {
      c.credentialTypes[0].shape.sha256 = "0".repeat(64);
    });
    expect(() => loadConfig(path)).toThrow(ConfigError);
    expect(() => loadConfig(path)).toThrow(/immutable/);
  });

  test("a credential type whose authority has no registry", () => {
    const path = env.writeConfig("no-registry.yaml", env.trqpUrl, (c) => {
      c.credentialTypes[0].authority = "did:web:nobody.example";
    });
    expect(() => loadConfig(path)).toThrow(/no trqp.registries entry/);
  });

  test("unknown keys are rejected", () => {
    const path = env.writeConfig("typo.yaml", env.trqpUrl, (c) => {
      c.trustlist = {};
    });
    expect(() => loadConfig(path)).toThrow(/additional properties: trustlist/);
  });
});
