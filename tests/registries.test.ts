/** trqp.registryList: the signed list of which registry governs each credential type. */
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { loadConfig } from "../src/config.js";
import { createApp } from "../src/http.js";
import { CredentialVerifier } from "../src/pipeline.js";
import type { HttpPost } from "../src/stages/authorization.js";
import type { FetchLike } from "../src/stages/did.js";
import { AUTHORITY, NOW, TYPE_ID, makeEnv, makeListSigner, signList, utopiaRegistries, type Env, type Signer } from "./helpers.js";

const LIST = "TEST-REGISTRY-LIST";
const TYPE = "TestRegistryList";
const LATER = "did:web:later.example";
const role = (extra: Record<string, unknown> = {}) => ({ action: "issue", resource: TYPE_ID, since: "2025-01-01T00:00:00Z", ...extra });
const registry = (authority: string, ...recognizedFor: unknown[]) => ({ authority, name: authority, endpoint: `https://${authority.slice(8)}`, recognizedFor });
const list = (registries: unknown[], extra: Record<string, unknown> = {}) => ({
  type: TYPE, sequence: 5, issued: "2026-12-01T00:00:00Z", nextUpdate: "2035-01-01T00:00:00Z", registries, ...extra,
});

let env: Env;
let signer: Signer;
let n = 0;
beforeAll(async () => {
  env = await makeEnv();
  signer = await makeListSigner();
  writeFileSync(join(env.dir, "registry-signer.pem"), signer.cert.toString("pem"));
});
afterAll(() => env.close());

function configFor(source: string, mutate: (c: any) => void = () => {}) {
  return env.writeConfig(`listed-${n++}.yaml`, env.trqpUrl, (c) => {
    c.trqp = { registryList: { source, list: LIST, type: TYPE, pinnedSigner: join(env.dir, "registry-signer.pem"), minSequence: 5 } };
    for (const t of c.credentialTypes) delete t.authority;
    mutate(c);
  });
}

/** A verifier reading `payload`, whose TRQP queries go to the test registry, whatever host they name. */
async function using(payload: unknown, by = signer) {
  const dir = mkdtempSync(join(tmpdir(), "cvs-registries-"));
  writeFileSync(join(dir, `${LIST}.jws`), await signList(JSON.stringify(payload), by, {}, signer.cert));
  const asked: string[] = [];
  const httpPost: HttpPost = async (url, body: any) => {
    asked.push(`${url} ${body.authority_id}`);
    return { status: 200, json: { ...body, authorized: true } };
  };
  const verifier = new CredentialVerifier(loadConfig(configFor(dir)), { httpPost });
  const authorization = async (issuanceTime?: string) => (await verifier.verify({ jwt: await env.sign(), issuanceTime }, { now: NOW })).stages.authorization;
  return { verifier, asked, authorization };
}

describe("the registry list decides which registry is asked", () => {
  test("a credential verifies, and the report names the authority", async () => {
    const { verifier, asked } = await using(list([registry(AUTHORITY, role())]));
    const r = await verifier.verify({ jwt: await env.sign() }, { now: NOW });
    expect(r.errors).toEqual([]);
    expect(r.stages.authorization.detail).toMatchObject({ authority: AUTHORITY, registry: "https://org.example/authorization" });
    expect(asked).toEqual([`https://org.example/authorization ${AUTHORITY}`]);
  });

  test("the one that governed the type at issuance time, after a handover too", async () => {
    const at = "2026-04-01T00:00:00Z";
    const { asked, authorization } = await using(list([registry(AUTHORITY, role({ until: at })), registry(LATER, role({ since: at }))]));
    await authorization("2026-03-31T23:59:59Z");
    await authorization(at);
    expect(asked).toEqual([`https://org.example/authorization ${AUTHORITY}`, `https://later.example/authorization ${LATER}`]);
  });

  test.each([
    ["another type", role({ resource: `${TYPE_ID}x` })],
    ["another action", role({ action: "revoke" })],
    ["a later time", role({ since: "2030-01-01T00:00:00Z" })],
    ["an earlier time", role({ until: "2025-02-01T00:00:00Z" })],
  ])("recognized only for %s: refused, and nobody is asked", async (_what, other) => {
    const { asked, authorization } = await using(list([registry(AUTHORITY, other)]));
    expect(await authorization()).toMatchObject({ status: "fail", code: "NO_REGISTRY_FOR_TYPE" });
    expect(asked).toEqual([]);
  });
});

describe("a list that can't be used leaves authorization unknown", () => {
  const good = () => [registry(AUTHORITY, role())];
  test.each([
    ["another list by the same signer", () => list(good(), { type: "OtherList" }), "REGISTRY_LIST_INVALID"],
    ["a certificate list by the same signer", () => ({ LoTE: {} }), "REGISTRY_LIST_INVALID"],
    ["rolled back", () => list(good(), { sequence: 4 }), "REGISTRY_LIST_INVALID"],
    ["no sequence", () => list(good(), { sequence: undefined }), "REGISTRY_LIST_INVALID"],
    ["no next update", () => list(good(), { nextUpdate: undefined }), "REGISTRY_LIST_INVALID"],
    ["past its next update", () => list(good(), { nextUpdate: "2026-12-02T00:00:00Z" }), "REGISTRY_LIST_STALE"],
    ["an endpoint without https", () => list([{ ...good()[0], endpoint: "http://org.example" }]), "REGISTRY_LIST_INVALID"],
    ["a date it can't read", () => list([registry(AUTHORITY, role({ until: "soon" }))]), "REGISTRY_LIST_INVALID"],
    ["two registries at once", () => list([...good(), registry(LATER, role({ since: "2026-01-01T00:00:00Z" }))]), "REGISTRY_LIST_INVALID"],
  ])("%s", async (_what, payload, code) => {
    const { asked, authorization, verifier } = await using(payload());
    expect(await authorization()).toMatchObject({ status: "indeterminate", code });
    expect(asked).toEqual([]);
    expect((await verifier.verify({ jwt: await env.sign() }, { now: NOW })).verified).toBe(false);
  });

  test("signed by another key", async () => {
    const { authorization } = await using(list(good()), await makeListSigner("CN=Impostor"));
    expect(await authorization()).toMatchObject({ status: "indeterminate", code: "REGISTRY_LIST_INVALID", detail: { check: 5 } });
  });

  test("not there; and then it is, without a restart", async () => {
    const jws = await signList(JSON.stringify(list(good())), signer);
    let up = false;
    const fetch: FetchLike = async () => ({ ok: up, status: up ? 200 : 503, text: async () => jws });
    const v = new CredentialVerifier(loadConfig(configFor("https://lists.example/v1/latest")), { fetch, httpPost: async (_u, b: any) => ({ status: 200, json: { ...b, authorized: true } }) });
    const ask = async () => (await v.verify({ jwt: await env.sign() }, { now: NOW })).stages.authorization;
    expect(await ask()).toMatchObject({ status: "indeterminate", code: "REGISTRY_LIST_UNAVAILABLE" });
    const app = createApp(v);
    expect((await request(app).get("/credential-types")).body[0]).toMatchObject({ id: TYPE_ID, authority: null });
    up = true;
    expect((await ask()).status).toBe("pass");
    expect((await request(app).get("/credential-types")).body[0].authority).toBe(AUTHORITY);
    expect((await request(app).get("/health")).body).toMatchObject({ status: "ok", registries: { sequence: 5, roles: 1, lastError: null } });
  });
});

describe("config", () => {
  test("a type can't name an authority as well", () => {
    expect(() => loadConfig(configFor("/nowhere", (c) => (c.credentialTypes[0].authority = AUTHORITY)))).toThrow(/remove authority/);
  });
  test("registries or a registry list, not both and not neither", () => {
    expect(() => loadConfig(configFor("/nowhere", (c) => (c.trqp.registries = [{ authority: AUTHORITY, endpoint: env.trqpUrl }])))).toThrow(/invalid/);
    expect(() => loadConfig(configFor("/nowhere", (c) => (c.trqp = {})))).toThrow(/invalid/);
  });
  test("the published list has a registry for every type Utopia's config accepts", async () => {
    const config = loadConfig(resolve(import.meta.dirname, "../config/verifier.utopia.yaml"));
    const registries = utopiaRegistries(config);
    const found = await Promise.all(config.credentialTypes.map(async (t) => (await registries.find(t, NOW))?.endpoint));
    expect(found).toEqual(["performers", "health", "citizenship"].map((r) => `https://${r}-registry.utopia-world.dev`));
  });
});
