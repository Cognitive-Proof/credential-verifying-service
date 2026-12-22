import { join, resolve } from "node:path";
import { gzipSync } from "node:zlib";
import jsigs from "jsonld-signatures";
import request from "supertest";
import { encode } from "base58-universal";
import { beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/http.js";
import { verifyPresentation } from "../src/presentation.js";
import { multikeyToJwk } from "../src/stages/did.js";
import { CHALLENGE, DOMAIN, ISSUER, type Kind, LIST_URL, MANDATORY, NOW, TYPE, makePhase4, newHolder, p256Issuer, present, type Holder } from "./phase4.js";

let env: Awaited<ReturnType<typeof makePhase4>>;
let holder: Holder;
beforeEach(async () => {
  env = await makePhase4();
  holder = await newHolder();
});

const verify = (credential: any, now = NOW) => env.verifier.verify({ credential }, { now });
const check = (presentation: any, o: Record<string, unknown> = {}) =>
  verifyPresentation(env.verifier, { presentation, challenge: CHALLENGE, domain: DOMAIN, expectedTypes: [TYPE], ...o }, { now: NOW });
const codes = (r: any) => r.errors.map((e: any) => e.code);

describe("ecdsa-sd-2023 credential", () => {
  it("verifies a derived proof through every stage, showing only what was revealed", async () => {
    const derived = await env.derive(await env.issue(holder.did));
    expect(Object.keys(derived.credentialSubject).sort()).toEqual(["citizen_number", "id"]);
    const r = await verify(derived);
    expect(r.errors).toEqual([]);
    expect(r.verified).toBe(true);
    expect(r.stages.proof.detail).toMatchObject({ verificationMethod: `${ISSUER}#key-1`, alg: "ecdsa-sd-2023" });
    expect(r.stages.status.detail).toEqual({ checked: [{ purpose: "revocation", list: LIST_URL, index: 4711 }] });
  });

  it("refuses the issuer's base proof", async () => {
    const r = await verify(await env.issue(holder.did));
    expect(r.verified).toBe(false);
    expect(r.stages.proof.code).toBe("BASE_PROOF_PRESENTED");
  });

  it("refuses a changed field, and a changed holder", async () => {
    const derived = await env.derive(await env.issue(holder.did));
    const field = structuredClone(derived);
    field.credentialSubject.citizen_number = "UT-00000000";
    expect((await verify(field)).stages.proof.code).toBe("SIGNATURE_INVALID");
    const subject = structuredClone(derived);
    subject.credentialSubject.id = (await newHolder()).did;
    expect((await verify(subject)).stages.proof.code).toBe("SIGNATURE_INVALID");
  });

  it("refuses a mandatory field being removed", async () => {
    const derived = await env.derive(await env.issue(holder.did));
    delete derived.credentialStatus;
    const r = await verify(derived);
    expect(r.stages.proof.code).toBe("SIGNATURE_INVALID");
    expect(r.verified).toBe(false);
  });

  it("refuses a proof by a key the issuer doesn't publish", async () => {
    const other = await p256Issuer();
    const derived = await env.derive(await env.issue(holder.did, { signer: other.key.signer() }));
    expect((await verify(derived)).stages.proof.code).toBe("SIGNATURE_INVALID");
  });

  it("refuses a credential whose status the issuer let the holder hide", async () => {
    const base = await env.issue(holder.did, { mandatory: MANDATORY.filter((p) => p !== "/credentialStatus") });
    const r = await verify(await env.derive(base));
    expect(r.stages.proof.status).toBe("pass");
    expect(r.stages.status.code).toBe("STATUS_MISSING");
    expect(r.verified).toBe(false);
  });

  // The same RDF statements, so the signature alone would still verify; the JSON would show no expiry.
  it("refuses an expiry date respelled as an IRI key", async () => {
    const derived = await env.derive(await env.issue(holder.did, { mutate: (c) => (c.validUntil = "2026-12-22T12:00:00Z") }));
    expect((await verify(derived)).stages.validity.code).toBe("CREDENTIAL_EXPIRED");
    const { validUntil, ...rest } = derived;
    const r = await verify({ ...rest, "https://www.w3.org/2018/credentials#validUntil": { "@type": "http://www.w3.org/2001/XMLSchema#dateTime", "@value": validUntil } });
    expect(r.verified).toBe(false);
    expect(r.stages.proof.code).toBe("JSONLD_NOT_PLAIN");
  });

  it("refuses a disclosed field respelled as an IRI key", async () => {
    const derived = await env.derive(await env.issue(holder.did));
    const { citizen_number, ...subject } = derived.credentialSubject;
    derived.credentialSubject = { ...subject, "https://citizens.utopia-world.dev/vocab/citizen_number": citizen_number };
    const r = await verify(derived);
    expect(r.verified).toBe(false);
    expect(r.stages.proof.code).toBe("JSONLD_NOT_PLAIN");
  });

  it("refuses inline contexts, keywords and unsigned empty values", async () => {
    const derived = await env.derive(await env.issue(holder.did));
    const nested = structuredClone(derived);
    nested.credentialSubject["@context"] = { nickname: "https://citizens.utopia-world.dev/vocab/given_name" };
    expect((await verify(nested)).stages.proof.code).toBe("JSONLD_NOT_PLAIN");
    const empty = structuredClone(derived);
    empty.credentialSubject.given_name = null;
    expect((await verify(empty)).stages.proof.code).toBe("JSONLD_NOT_PLAIN");
    const inline = structuredClone(derived);
    inline["@context"].push({ nickname: "https://citizens.utopia-world.dev/vocab/given_name" });
    expect((await verify(inline)).stages.identify.code).toBe("CONTEXT_MISMATCH");
  });

  it("refuses a cryptosuite it doesn't accept on credentials", async () => {
    const derived = await env.derive(await env.issue(holder.did));
    derived.proof.cryptosuite = "eddsa-rdfc-2022";
    expect((await verify(derived)).stages.proof.code).toBe("ALG_NOT_ACCEPTED");
  });

  it("converts a P-256 Multikey to the same JWK as the library, and refuses a point off the curve", async () => {
    const { key, publicJwk } = env.issuer;
    expect(multikeyToJwk(key.publicKeyMultibase ?? (await key.export({ publicKey: true })).publicKeyMultibase)).toEqual({
      kty: "EC", crv: "P-256", x: publicJwk.x, y: publicJwk.y,
    });
    // About half of all x values are on no point of the curve, so some of the first 20 aren't.
    const offCurve = [...Array(20).keys()].some((x) => {
      const bytes = new Uint8Array(35);
      bytes.set([0x80, 0x24, 0x02]);
      bytes[34] = x;
      try {
        multikeyToJwk(`z${encode(bytes)}`);
        return false;
      } catch (e) {
        return /not a point on the curve/.test((e as Error).message);
      }
    });
    expect(offCurve).toBe(true);
  });
});

describe("status", () => {
  let card: any;
  beforeEach(async () => {
    card = await env.derive(await env.issue(holder.did));
  });
  const serve = (list: any) => (env.web[LIST_URL] = async () => Response.json(list));
  const status = async () => {
    const r = await verify(card);
    if (r.stages.status.status !== "pass") expect(r.verified).toBe(false);
    return r.stages.status;
  };

  it("reports a revoked credential", async () => {
    serve(await env.statusList([4711]));
    expect(await status()).toMatchObject({ status: "fail", code: "CREDENTIAL_REVOKED" });
  });

  it("isn't confused by neighbouring indexes", async () => {
    serve(await env.statusList([4704, 4710, 4712, 4719]));
    expect((await status()).status).toBe("pass");
  });

  it("accepts a list signed with eddsa-rdfc-2022 by another assertion key", async () => {
    const { key } = await newHolder();
    key.id = `${ISSUER}#status`;
    key.controller = ISSUER;
    env.didDocument.verificationMethod.push(await key.export({ publicKey: true, includeContext: false }));
    env.didDocument.assertionMethod.push(key.id);
    serve(await env.statusList([4711], { signer: key.signer(), suite: "eddsa" }));
    expect((await status()).code).toBe("CREDENTIAL_REVOKED");
    env.didDocument.assertionMethod.pop();
    expect((await status()).code).toBe("STATUS_LIST_INVALID");
  });

  it("is indeterminate when the list can't be read", async () => {
    const unavailable = { status: "indeterminate", code: "STATUS_LIST_UNAVAILABLE" };
    delete env.web[LIST_URL];
    expect(await status()).toMatchObject(unavailable);
    env.web[LIST_URL] = async () => new Response("down", { status: 503 });
    expect(await status()).toMatchObject(unavailable);
    env.web[LIST_URL] = () => new Promise(() => {});
    expect(await status()).toMatchObject(unavailable);
    // Headers, then a body that never ends: the timeout covers the body too.
    env.web[LIST_URL] = async () => new Response(new ReadableStream({ start: (c) => c.enqueue(new Uint8Array([123])) }));
    expect(await status()).toMatchObject(unavailable);
    env.web[LIST_URL] = async () => new Response(new Uint8Array(2 * 1024 * 1024));
    expect(await status()).toMatchObject({ ...unavailable, message: expect.stringContaining("larger than") });
  });

  it("limits the decompressed size", async () => {
    const bomb = "u" + gzipSync(Buffer.alloc(64 * 1024 * 1024)).toString("base64url");
    serve(await env.statusList([], { mutate: (c) => (c.credentialSubject.encodedList = bomb) }));
    expect(await status()).toMatchObject({ status: "indeterminate", message: expect.stringContaining("decompresses to more than") });
  });

  it("refuses an altered list, another issuer's, another purpose, a short one and another list's id", async () => {
    const altered = await env.statusList([4711]);
    altered.credentialSubject.encodedList = (await env.statusList()).credentialSubject.encodedList;
    serve(altered);
    expect(await status()).toMatchObject({ status: "fail", code: "STATUS_LIST_INVALID", detail: { reason: "SIGNATURE_INVALID" } });
    const unsigned = await env.statusList();
    delete unsigned.proof;
    serve(unsigned);
    expect((await status()).code).toBe("STATUS_LIST_INVALID");
    for (const mutate of [
      (c: any) => (c.issuer = "did:web:hospital.utopia-world.dev"),
      (c: any) => (c.credentialSubject.statusPurpose = "suspension"),
      (c: any) => (c.id = `${LIST_URL}0`),
    ]) {
      serve(await env.statusList([], { mutate }));
      expect(await status()).toMatchObject({ status: "fail", code: "STATUS_LIST_INVALID" });
    }
    serve(await env.statusList([], { length: 8192 }));
    expect((await status()).message).toMatch(/the minimum is 131072/);
  });

  it("is indeterminate for a list past its validUntil", async () => {
    serve(await env.statusList([], { mutate: (c) => (c.validUntil = "2026-12-22T01:00:00Z") }));
    expect(await status()).toMatchObject({ status: "indeterminate", code: "STATUS_LIST_UNAVAILABLE" });
  });

  it("only fetches https URLs on the issuer's own host", async () => {
    for (const url of ["http://citizens.utopia-world.dev/status/1", "https://evil.example/status/1", "https://citizens.utopia-world.dev:8443/status/1", "https://citizens.utopia-world.dev.evil.example/1", "https://a:b@citizens.utopia-world.dev/status/1"]) {
      env.fetched.length = 0;
      card = await env.derive(await env.issue(holder.did, { mutate: (c) => (c.credentialStatus.statusListCredential = url) }));
      expect(await status()).toMatchObject({ status: "fail", code: "STATUS_URL_NOT_ALLOWED" });
      expect(env.fetched).toEqual(["https://citizens.utopia-world.dev/.well-known/did.json"]);
    }
  });

  it("refuses an index outside the list", async () => {
    card = await env.derive(await env.issue(holder.did, { mutate: (c) => (c.credentialStatus.statusListIndex = "131072") }));
    expect(await status()).toMatchObject({ status: "fail", code: "STATUS_LIST_INVALID" });
  });

  it("doesn't fetch the list of a credential whose proof failed", async () => {
    card.credentialSubject.citizen_number = "UT-00000000";
    expect(await status()).toMatchObject({ status: "skipped", detail: { dependsOn: ["proof"] } });
    expect(env.fetched).not.toContain(LIST_URL);
  });
});

describe("presentation", () => {
  let derived: any;
  beforeEach(async () => {
    derived = await env.derive(await env.issue(holder.did));
  });

  it("verifies, and returns the disclosed subject", async () => {
    const r = await check(await present(holder, [derived]));
    expect(r.errors).toEqual([]);
    expect(r).toMatchObject({ verified: true, holder: holder.did, presentation: { status: "pass" } });
    expect(r.credentials).toHaveLength(1);
    expect(r.credentials[0].credentialType).toBe(TYPE);
    expect(r.credentials[0].disclosed).toEqual({ id: holder.did, citizen_number: "UT-12345678" });
  });

  it("refuses the wrong challenge and the wrong domain", async () => {
    const wrongChallenge = await check(await present(holder, [derived], { challenge: "another" }));
    expect(wrongChallenge.verified).toBe(false);
    expect(wrongChallenge.presentation.code).toBe("CHALLENGE_MISMATCH");
    const wrongDomain = await check(await present(holder, [derived], { domain: "store.utopia-world.dev" }));
    expect(wrongDomain.verified).toBe(false);
    expect(wrongDomain.presentation.code).toBe("DOMAIN_MISMATCH");
    const manyDomains = await check(await present(holder, [derived], { domain: ["store.utopia-world.dev", DOMAIN] }));
    expect(manyDomains.presentation.code).toBe("DOMAIN_MISMATCH");
  });

  it("refuses a challenge or domain edited after signing", async () => {
    const vp = await present(holder, [derived], { challenge: "another" });
    vp.proof.challenge = CHALLENGE;
    expect((await check(vp)).presentation.code).toBe("SIGNATURE_INVALID");
    const vp2 = await present(holder, [derived], { domain: "store.utopia-world.dev" });
    vp2.proof.domain = DOMAIN;
    expect((await check(vp2)).presentation.code).toBe("SIGNATURE_INVALID");
  });

  it("refuses someone else's credential, however the thief presents it", async () => {
    const thief = await newHolder();
    const own = await check(await present(thief, [derived]));
    expect(own.verified).toBe(false);
    expect(own.presentation.status).toBe("pass");
    expect(codes(own)).toEqual(["HOLDER_MISMATCH"]);

    const claimed = await check(await present(thief, [derived], { mutate: (vp) => (vp.holder = holder.did) }));
    expect(claimed.verified).toBe(false);
    expect(claimed.presentation.code).toBe("KID_NOT_HOLDER");
  });

  it("refuses a tampered presentation and a tampered credential", async () => {
    const vp = await present(holder, [derived]);
    vp.verifiableCredential = [await env.derive(await env.issue(holder.did), ["/credentialSubject/given_name"])];
    expect((await check(vp)).presentation.code).toBe("SIGNATURE_INVALID");

    derived.credentialSubject.citizen_number = "UT-00000000";
    const r = await check(await present(holder, [derived]));
    expect(r.presentation.status).toBe("pass");
    expect(r.verified).toBe(false);
    expect(codes(r)).toContain("SIGNATURE_INVALID");
    expect(r.credentials[0].disclosed).toBeNull();
  });

  it("refuses a base proof", async () => {
    const r = await check(await present(holder, [await env.issue(holder.did)]));
    expect(r.verified).toBe(false);
    expect(codes(r)).toEqual(["BASE_PROOF_PRESENTED"]);
    expect(r.credentials[0].disclosed).toBeNull();
  });

  it("refuses a revoked credential, and one whose list is unreachable", async () => {
    env.web[LIST_URL] = async () => Response.json(await env.statusList([4711]));
    const revoked = await check(await present(holder, [derived]));
    expect(revoked.verified).toBe(false);
    expect(revoked.errors).toMatchObject([{ credential: 0, stage: "status", status: "fail", code: "CREDENTIAL_REVOKED" }]);
    delete env.web[LIST_URL];
    const unknown = await check(await present(holder, [derived]));
    expect(unknown.verified).toBe(false);
    expect(unknown.errors).toMatchObject([{ credential: 0, stage: "status", status: "indeterminate", code: "STATUS_LIST_UNAVAILABLE" }]);
  });

  it("refuses when an expected type is missing", async () => {
    const lab = "https://hospital.utopia-world.dev/credentials/LabResult/v1";
    const r = await check(await present(holder, [derived]), { expectedTypes: [TYPE, lab] });
    expect(r.verified).toBe(false);
    expect(r.errors).toMatchObject([{ stage: "expectedTypes", code: "EXPECTED_TYPE_MISSING" }]);
    const none = await check(await present(holder, []));
    expect(none.verified).toBe(false);
    expect(codes(none)).toEqual(["EXPECTED_TYPE_MISSING"]);
  });

  it("accepts no credentials when none are expected: proof of control of the holder DID", async () => {
    expect(await check(await present(holder, []), { expectedTypes: [] })).toMatchObject({ verified: true, holder: holder.did, credentials: [] });
  });

  it("refuses one bad credential among good ones", async () => {
    const other = await env.derive(await env.issue((await newHolder()).did));
    const r = await check(await present(holder, [derived, other]));
    expect(r.verified).toBe(false);
    expect(r.errors).toMatchObject([{ credential: 1, code: "HOLDER_MISMATCH" }]);
  });

  it("refuses the wrong purpose, an expired proof and a holder that isn't a did:key", async () => {
    const purpose = new jsigs.purposes.AssertionProofPurpose();
    expect((await check(await present(holder, [derived], { purpose }))).presentation.code).toBe("PURPOSE_MISMATCH");
    const expired = await present(holder, [derived], { proof: { expires: "2026-12-22T00:00:00Z" } });
    expect((await check(expired)).presentation.code).toBe("PROOF_EXPIRED");
    const web = await present(holder, [derived], { mutate: (vp) => (vp.holder = ISSUER) });
    expect((await check(web)).presentation.code).toBe("DID_METHOD_NOT_SUPPORTED");
  });

  it("refuses more than one proof, or none", async () => {
    const vp = await present(holder, [derived]);
    expect((await check({ ...vp, proof: [vp.proof, vp.proof] })).presentation.code).toBe("MALFORMED_PRESENTATION");
    const { proof, ...bare } = vp;
    expect((await check(bare)).presentation.code).toBe("MALFORMED_PRESENTATION");
    expect(proof.cryptosuite).toBe("eddsa-rdfc-2022");
  });

  it("survives junk credentials", async () => {
    const vp = await present(holder, [derived]);
    const r = await check({ ...vp, verifiableCredential: [null, 1, "x", [], {}] });
    expect(r.verified).toBe(false);
    expect(r.credentials).toHaveLength(5);
  });
});

describe("POST /verify-presentation", () => {
  it("answers with the contract's shape", async () => {
    // The endpoint uses the real clock, so the fixture dates must straddle it.
    const from = new Date(Date.now() - 3600_000).toISOString().replace(/\.\d+/, "");
    env.web[LIST_URL] = async () => Response.json(await env.statusList([], { mutate: (c) => (c.validFrom = from) }));
    const derived = await env.derive(await env.issue(holder.did, { mutate: (c) => (c.validFrom = from) }));
    const presentation = await present(holder, [derived]);
    const app = createApp(env.verifier);
    const body = { presentation, challenge: CHALLENGE, domain: DOMAIN, expectedTypes: [TYPE] };
    const ok = await request(app).post("/verify-presentation").send(body);
    expect(ok.status).toBe(200);
    expect(ok.body.errors).toEqual([]);
    expect(Object.keys(ok.body).sort()).toEqual(["credentials", "errors", "holder", "presentation", "verified"]);
    expect(ok.body.verified).toBe(true);
    const refused = await request(app).post("/verify-presentation").send({ ...body, challenge: "x" });
    expect(refused.status).toBe(200);
    expect(refused.body.verified).toBe(false);
    for (const missing of ["presentation", "challenge", "domain", "expectedTypes"]) {
      expect((await request(app).post("/verify-presentation").send({ ...body, [missing]: undefined })).status).toBe(400);
    }
  });
});

describe("config/verifier.utopia.yaml", () => {
  const REPO = resolve(import.meta.dirname, "..");
  // As the contract lists them. The contexts and shapes are the ones the issuers publish.
  const LAB: Kind = {
    did: "did:web:hospital.utopia-world.dev",
    type: "https://hospital.utopia-world.dev/credentials/LabResult/v1",
    vcType: "LabResultCredential",
    context: "https://hospital.utopia-world.dev/contexts/LabResult/v1.jsonld",
    contextFile: join(REPO, "config/contexts/LabResult-v1.jsonld"),
    listUrl: "https://hospital.utopia-world.dev/status/1",
    subject: {
      test_code: "body-temperature", test_name: "Body temperature", low: 13.7, high: 46.5, unit: "°C", range_kind: "survivable extreme",
      finding: "Human", source_url: "https://example.org/source", collected_at: "2026-12-22T09:00:00Z", test_data: true,
    },
    reveal: ["test_name", "low", "high", "unit", "finding"].map((f) => `/credentialSubject/${f}`),
  };

  it.each([["LabResult", LAB]])("verifies a presented %s, and applies its shape", async (_name, kind) => {
    const utopia = await makePhase4(kind, join(REPO, "config/verifier.utopia.yaml"));
    const ask = async (base: any) =>
      verifyPresentation(
        utopia.verifier,
        { presentation: await present(holder, [await utopia.derive(base)]), challenge: CHALLENGE, domain: DOMAIN, expectedTypes: [kind.type] },
        { now: NOW },
      );
    const good = await ask(await utopia.issue(holder.did));
    expect(good.errors).toEqual([]);
    expect(good.verified).toBe(true);
    const shown = kind.reveal.map((p) => p.split("/")[2]);
    expect(good.credentials[0].disclosed).toEqual({ id: holder.did, ...Object.fromEntries(shown.map((f) => [f, kind.subject[f]])) });

    const field = shown[0];
    const bad = await ask(await utopia.issue(holder.did, { mutate: (c) => (c.credentialSubject[field] = "") }));
    expect(codes(bad)).toEqual(["SHACL_VIOLATION"]);
  });
});
