/**
 * ETSI trust list provider: lists built and signed here exactly like trust-list-c2pa does
 * (LoTE JSON, ServiceHistory newest first, compact JWS ES384 with x5c, x5t#S256 and iat).
 */
import { createHash, webcrypto } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { loadConfig } from "../src/config.js";
import { CredentialVerifier } from "../src/pipeline.js";
import { EtsiTrustListProvider } from "../src/trustlist/etsi.js";
import { TrustListError } from "../src/trustlist/provider.js";
import { NOW, makeEnv, type Env } from "./helpers.js";

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const LIST = "CAWG-IDENTITY-TRUST-LIST";
const SCHEME = "CAWG Identity Trust List (DEV / TEST)";
const TRUSTED = "http://c2pa.org/conformance/trust-list/trusted";
const UNTRUSTED = "http://c2pa.org/conformance/trust-list/untrusted";

async function makeListSigner(name = "CN=Test Trust List Signer") {
  const keys = (await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"])) as unknown as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "0a",
    name,
    notBefore: new Date("2025-01-01T00:00:00Z"),
    notAfter: new Date("2035-01-01T00:00:00Z"),
    keys: keys as any,
    signingAlgorithm: { name: "ECDSA", hash: "SHA-384" },
  });
  return { cert, keys };
}
type Signer = Awaited<ReturnType<typeof makeListSigner>>;

interface EntitySpec {
  name: string;
  cert: x509.X509Certificate;
  history: Array<{ status: string; since: string }>; // oldest first, as in trust-list-c2pa entries
}

function buildLote(entities: EntitySpec[], opts: { seq?: number; nextUpdate?: string; scheme?: string } = {}) {
  const svc = (e: EntitySpec) => {
    const identity = { X509Certificates: [{ val: Buffer.from(e.cert.rawData).toString("base64") }] };
    const current = e.history[e.history.length - 1];
    const out: any = {
      ServiceInformation: {
        ServiceName: [{ lang: "en", value: `${e.name} service` }],
        ServiceDigitalIdentity: identity,
        ServiceStatus: current.status === "trusted" ? TRUSTED : UNTRUSTED,
        StatusStartingTime: current.since,
      },
    };
    const previous = e.history.slice(0, -1).reverse();
    if (previous.length) {
      out.ServiceHistory = previous.map((h) => ({
        ServiceName: [{ lang: "en", value: `${e.name} service` }],
        ServiceDigitalIdentity: identity,
        ServiceStatus: h.status === "trusted" ? TRUSTED : UNTRUSTED,
        StatusStartingTime: h.since,
      }));
    }
    return out;
  };
  return {
    LoTE: {
      ListAndSchemeInformation: {
        LoTESequenceNumber: opts.seq ?? 7,
        SchemeName: [{ lang: "en", value: opts.scheme ?? SCHEME }],
        ListIssueDateTime: "2026-12-01T00:00:00Z",
        NextUpdate: opts.nextUpdate ?? "2030-01-01T00:00:00Z",
      },
      TrustedEntitiesList: entities.map((e) => ({
        TrustedEntityInformation: { TEName: [{ lang: "en", value: e.name }] },
        TrustedEntityServices: [svc(e)],
      })),
    },
  };
}

/** Signs like trust-list-c2pa (compact JWS, ES384). WebCrypto directly, so legacy `crit: ["sigT"]` headers can be produced too. */
async function signList(payload: string, signer: Signer, header: Record<string, unknown> = {}, headerCert = signer.cert) {
  const der = Buffer.from(headerCert.rawData);
  const h = {
    alg: "ES384",
    typ: "jose",
    cty: "json",
    x5c: [der.toString("base64")],
    "x5t#S256": createHash("sha256").update(der).digest("base64url"),
    iat: Math.floor(Date.parse("2026-12-01T00:00:00Z") / 1000),
    ...header,
  };
  const input = `${Buffer.from(JSON.stringify(h)).toString("base64url")}.${Buffer.from(payload).toString("base64url")}`;
  const sig = await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, signer.keys.privateKey, new TextEncoder().encode(input));
  return `${input}.${Buffer.from(sig).toString("base64url")}`;
}

/** Writes <dir>/<LIST>.jws/.json and returns the directory. */
async function publish(signer: Signer, lote: unknown, opts: { header?: Record<string, unknown>; json?: string; headerCert?: x509.X509Certificate } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "cvs-etsi-"));
  const payload = JSON.stringify(lote, null, 2);
  writeFileSync(join(dir, `${LIST}.jws`), await signList(payload, signer, opts.header, opts.headerCert));
  writeFileSync(join(dir, `${LIST}.json`), opts.json ?? payload);
  return dir;
}

let env: Env;
let signer: Signer;
let pinnedPath: string;
let entities: EntitySpec[];

beforeAll(async () => {
  env = await makeEnv();
  signer = await makeListSigner();
  pinnedPath = join(env.dir, "list-signer.pem");
  writeFileSync(pinnedPath, signer.cert.toString("pem"));
  entities = [
    { name: "Test CAWG Root", cert: env.root.cert, history: [{ status: "trusted", since: "2025-01-01T00:00:00Z" }] },
    {
      name: "Retired CAWG Root",
      cert: env.oldRoot.cert,
      history: [
        { status: "trusted", since: "2025-01-01T00:00:00Z" },
        { status: "untrusted", since: "2026-03-01T00:00:00Z" },
      ],
    },
  ];
});
afterAll(async () => {
  await env.close();
});

function provider(source: string, extra: Partial<ConstructorParameters<typeof EtsiTrustListProvider>[0]> = {}) {
  return new EtsiTrustListProvider({
    source,
    list: LIST,
    schemeName: SCHEME,
    pinnedSignerPem: signer.cert.toString("pem"),
    minSequence: 0,
    refreshSeconds: 3600,
    compareJson: true,
    fetch: globalThis.fetch as any,
    ...extra,
  });
}

async function expectListError(p: EtsiTrustListProvider, code: string, check?: number, message?: RegExp) {
  const err = await p.anchors().then(
    () => null,
    (e) => e,
  );
  expect(err).toBeInstanceOf(TrustListError);
  expect(err.code).toBe(code);
  if (check !== undefined) expect(err.detail.check).toBe(check);
  if (message) expect(err.message).toMatch(message);
}

describe("EtsiTrustListProvider: the nine checks", () => {
  test("a good list yields anchors with oldest-first history", async () => {
    const p = provider(await publish(signer, buildLote(entities)));
    const anchors = await p.anchors();
    expect(anchors.map((a) => a.name)).toEqual(["Test CAWG Root", "Retired CAWG Root"]);
    expect(anchors[1].statusHistory).toEqual([
      { status: "trusted", since: "2025-01-01T00:00:00Z" },
      { status: "untrusted", since: "2026-03-01T00:00:00Z" },
    ]);
    expect(p.status()).toMatchObject({ provider: "etsi", sequence: 7, anchors: 2, lastError: null });
  });

  test("1: alg other than ES384", async () => {
    const dir = await publish(signer, buildLote(entities));
    const [, payload] = readFileSync(join(dir, `${LIST}.jws`), "utf8").split(".");
    const h = Buffer.from(JSON.stringify({ alg: "HS256" })).toString("base64url");
    writeFileSync(join(dir, `${LIST}.jws`), `${h}.${payload}.AAAA`);
    await expectListError(provider(dir), "TRUST_LIST_INVALID", 1);
  });

  test("2: both iat and sigT", async () => {
    await expectListError(provider(await publish(signer, buildLote(entities), { header: { sigT: "2026-12-01T00:00:00Z", crit: ["sigT"] } })), "TRUST_LIST_INVALID", 2);
  });

  test("2: legacy sigT (in crit) is accepted", async () => {
    const dir = await publish(signer, buildLote(entities), { header: { iat: undefined, sigT: "2026-12-01T00:00:00Z", crit: ["sigT"] } });
    expect(await provider(dir).anchors()).toHaveLength(2);
  });

  test("3: x5c is not the pinned certificate", async () => {
    const other = await makeListSigner("CN=Other Signer");
    await expectListError(provider(await publish(signer, buildLote(entities), { headerCert: other.cert })), "TRUST_LIST_INVALID", 3, /x5c\[0\] is not the pinned/);
  });

  test("4: signing time outside the pinned certificate's validity", async () => {
    await expectListError(provider(await publish(signer, buildLote(entities), { header: { iat: Math.floor(Date.parse("2024-06-01T00:00:00Z") / 1000) } })), "TRUST_LIST_INVALID", 4);
  });

  test("5: signed by a different key than the pinned certificate's", async () => {
    const other = await makeListSigner("CN=Impostor");
    // Header claims the pinned cert, but the impostor key signs.
    await expectListError(provider(await publish(other, buildLote(entities), { headerCert: signer.cert })), "TRUST_LIST_INVALID", 5, /does not verify/);
  });

  test("6: a different list signed by the same key", async () => {
    await expectListError(provider(await publish(signer, buildLote(entities, { scheme: "C2PA Trust List (DEV)" }))), "TRUST_LIST_INVALID", 6, /wrong list/);
  });

  test("7: published .json differs from the signed payload", async () => {
    await expectListError(provider(await publish(signer, buildLote(entities), { json: "{}" })), "TRUST_LIST_INVALID", 7);
  });

  test("8: past NextUpdate", async () => {
    await expectListError(provider(await publish(signer, buildLote(entities, { nextUpdate: "2026-12-01T00:00:00Z" }))), "TRUST_LIST_STALE", 8);
  });

  test("9: rollback below minSequence, and the highest sequence persists across restarts", async () => {
    await expectListError(provider(await publish(signer, buildLote(entities, { seq: 3 })), { minSequence: 5 }), "TRUST_LIST_INVALID", 9, /rollback/);

    const stateFile = join(mkdtempSync(join(tmpdir(), "cvs-state-")), "state.json");
    await provider(await publish(signer, buildLote(entities, { seq: 9 })), { stateFile }).anchors();
    expect(JSON.parse(readFileSync(stateFile, "utf8"))).toEqual({ [LIST]: 9 });
    await expectListError(provider(await publish(signer, buildLote(entities, { seq: 8 })), { stateFile }), "TRUST_LIST_INVALID", 9);
  });
});

describe("refresh and fail-closed", () => {
  test("a failed refresh keeps the last verified list until NextUpdate, then fails closed", async () => {
    const jws = await signList(JSON.stringify(buildLote(entities, { nextUpdate: "2027-01-01T00:00:00Z" })), signer);
    let up = true;
    let clock = new Date("2026-12-19T00:00:00Z");
    const fetch = async (url: string) => {
      if (!up) throw new Error("connect ECONNREFUSED");
      return { ok: true, status: 200, text: async () => (url.endsWith(".jws") ? jws : "") };
    };
    const p = provider("https://lists.example/v1/latest", { fetch, compareJson: false, refreshSeconds: 60, now: () => clock });
    expect(await p.anchors()).toHaveLength(2);

    up = false;
    clock = new Date("2026-12-20T00:00:00Z"); // refresh due, list still within NextUpdate
    expect(await p.anchors()).toHaveLength(2);
    expect(p.status().lastError).toMatch(/TRUST_LIST_UNAVAILABLE/);

    clock = new Date("2027-01-02T00:00:00Z"); // past NextUpdate
    await expectListError(p, "TRUST_LIST_STALE", undefined, /passed its NextUpdate/);
  });

  test("HTTP errors name the URL", async () => {
    const p = provider("https://lists.example/v1/latest", { fetch: async () => ({ ok: false, status: 404, text: async () => "" }) });
    await expectListError(p, "TRUST_LIST_UNAVAILABLE", undefined, /lists\.example\/v1\/latest\/CAWG-IDENTITY-TRUST-LIST\.jws returned HTTP 404/);
  });
});

describe("pipeline with trustList.mode etsi", () => {
  const etsiConfig = (name: string, source: string, extra: Record<string, unknown> = {}) =>
    env.writeConfig(name, env.trqpUrl, (c) => {
      c.trustList = { mode: "etsi", etsi: { source, list: LIST, schemeName: SCHEME, pinnedSigner: pinnedPath, compareJson: true, ...extra } };
    });

  test("a valid credential verifies against the signed list", async () => {
    const v = new CredentialVerifier(loadConfig(etsiConfig("etsi.yaml", await publish(signer, buildLote(entities)))));
    const r = await v.verify({ jwt: await env.sign() }, { now: NOW });
    expect(r.verified).toBe(true);
    expect(r.stages.trustList.message).toBe('Signer certificate chains to "Test CAWG Root".');
  });

  test("an anchor marked untrusted in ServiceHistory is evaluated at issuance time", async () => {
    const { makeLeaf, derB64 } = await import("../scripts/pki.js");
    const leaf = await makeLeaf("CN=Member Example Agent", env.oldRoot, { keys: env.leaf.keys });
    const v = new CredentialVerifier(loadConfig(etsiConfig("etsi2.yaml", await publish(signer, buildLote(entities)))));
    const jwt = await env.sign(undefined, { x5c: [derB64(leaf.cert)] });
    expect((await v.verify({ jwt }, { now: NOW })).stages.trustList.code).toBe("SIGNER_ANCHOR_UNTRUSTED_AT_TIME");
    expect((await v.verify({ jwt, issuanceTime: "2026-02-01T00:00:00Z" }, { now: NOW })).stages.trustList.status).toBe("pass");
  });

  test("an invalid list makes the trust-list stage indeterminate, with the failed check", async () => {
    const v = new CredentialVerifier(loadConfig(etsiConfig("etsi3.yaml", await publish(signer, buildLote(entities, { scheme: "C2PA Trust List (DEV)" })))));
    const r = await v.verify({ jwt: await env.sign() }, { now: NOW });
    expect(r.stages.trustList).toMatchObject({ status: "indeterminate", code: "TRUST_LIST_INVALID" });
    expect(r.stages.trustList.detail?.check).toBe(6);
    expect(r.stages.trustList.message).toMatch(/cannot be determined/);
  });

  test("pinnedSignerSha256 mismatch stops startup", () => {
    const path = etsiConfig("etsi4.yaml", "/nonexistent", { pinnedSignerSha256: "00".repeat(32) });
    expect(() => new CredentialVerifier(loadConfig(path))).toThrow(/config pins/);
  });
});
