/**
 * Test environment: throwaway PKI, a DID document, a trust list in trust-list-c2pa entry format,
 * a real TRQP registry (HTTPTRQPService + AdminPolicyService from cawg-trqp) on an ephemeral port,
 * and a config file pointing at all of it.
 */
import { createHash, webcrypto } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { HTTPTRQPService } from "@cognitiveproof/cawg-trqp";
import { AdminPolicyService, InMemoryAdminStore } from "@cognitiveproof/cawg-trqp-plugin-admin";
import * as x509 from "@peculiar/x509";
import YAML from "yaml";
import { loadConfig, type VerifierConfig } from "../src/config.js";
import { createRegistryDirectory } from "../src/registries.js";
import { CredentialVerifier } from "../src/pipeline.js";
import {
  derB64,
  didWebDocument,
  makeIntermediate,
  makeLeaf,
  makeRoot,
  professionalLicence,
  signVcJwt,
} from "../scripts/pki.js";

export const ISSUER = "did:web:member.example";
export const AUTHORITY = "did:web:org.example";
export const TYPE_ID = "https://org.example/credentials/ProfessionalLicence/v1";
export const NOW = new Date("2026-12-19T12:00:00Z");
const REPO = resolve(import.meta.dirname, "..");

export async function makeEnv() {
  const dir = mkdtempSync(join(tmpdir(), "cvs-test-"));
  mkdirSync(join(dir, "entries"));
  mkdirSync(join(dir, "certs"));

  const root = await makeRoot("CN=Test CAWG Root, O=Test Org");
  const ica = await makeIntermediate("CN=Test CAWG Issuing CA, O=Test Org", root);
  const leaf = await makeLeaf("CN=Member Example Agent, O=Member Example", ica);

  // A second root whose trust ended (status history: trusted, then untrusted from 2026-03-01).
  const oldRoot = await makeRoot("CN=Retired CAWG Root, O=Test Org");
  // An unlisted root.
  const rogueRoot = await makeRoot("CN=Rogue Root");

  writeFileSync(join(dir, "certs", "root.pem"), root.cert.toString("pem"));
  writeFileSync(join(dir, "certs", "old-root.pem"), oldRoot.cert.toString("pem"));
  writeFileSync(
    join(dir, "entries", "test-root.yaml"),
    YAML.stringify({
      name: "Test CAWG Root",
      services: [{ cert: "certs/root.pem", status_history: [{ status: "trusted", since: "2025-01-01T00:00:00Z" }] }],
    }),
  );
  writeFileSync(
    join(dir, "entries", "retired-root.yaml"),
    YAML.stringify({
      name: "Retired CAWG Root",
      services: [
        {
          cert: "certs/old-root.pem",
          status_history: [
            { status: "trusted", since: "2025-01-01T00:00:00Z" },
            { status: "untrusted", since: "2026-03-01T00:00:00Z" },
          ],
        },
      ],
    }),
  );

  const didDoc = await didWebDocument(ISSUER, leaf.keys.publicKey);
  writeFileSync(join(dir, "member.did.json"), JSON.stringify(didDoc, null, 2));

  // TRQP registry: member authorized 2026-01-01, revoked effective 2026-07-01 (framework §5.1 example).
  const store = new InMemoryAdminStore();
  await store.insertGrant({
    id: "g-member-1",
    entity_id: ISSUER,
    authority_id: AUTHORITY,
    action: "issue",
    resource: TYPE_ID,
    context: {},
    authorized: true,
    expires: null,
    policy_epoch: "epoch-1",
    evidence: ["approved:board-2025-12"],
    reason: null,
    granted_at: "2026-01-01T00:00:00Z",
    granted_by: "admin",
    revoked_at: "2026-07-01T00:00:00Z",
    revoked_by: "admin",
    request_id: null,
  });
  const trqp = new HTTPTRQPService(new AdminPolicyService({ store }) as any);
  const server: Server = await new Promise((ok) => {
    const s = trqp.app.listen(0, "127.0.0.1", () => ok(s));
  });
  const port = (server.address() as AddressInfo).port;

  const cfg = (endpoint: string) => ({
    trqp: { registries: [{ authority: AUTHORITY, endpoint, timeoutMs: 2000 }] },
    trustList: { mode: "mock", mock: { entries: join(dir, "entries"), baseDir: dir } },
    proof: { didDocuments: { [ISSUER]: join(dir, "member.did.json") } },
    contexts: [
      {
        url: "https://www.w3.org/ns/credentials/v2",
        file: join(REPO, "config/contexts/credentials-v2.jsonld"),
        sha256: "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734",
      },
    ],
    credentialTypes: [
      {
        id: TYPE_ID,
        name: "Professional Licence",
        authority: AUTHORITY,
        vcType: "ProfessionalLicence",
        typeIri: "https://org.example/vocab/ProfessionalLicence",
        context: {
          url: "https://org.example/contexts/ProfessionalLicence/v1.jsonld",
          file: join(REPO, "config/contexts/ProfessionalLicence-v1.jsonld"),
          sha256: "97aec322f8aa5265902dab5580688ebed42de0487e1297b974c2681324fc1b23",
        },
        shape: {
          file: join(REPO, "config/shapes/ProfessionalLicence-v1.ttl"),
          sha256: "b8edc1931d51e6f374f6a9bc815f41f05150b6202494b50258a5025183a40b4b",
          shapeIri: "https://org.example/vocab/ProfessionalLicenceShape",
        },
        trqp: { action: "issue", resource: TYPE_ID },
      },
    ],
  });
  const writeConfig = (name: string, endpoint: string, mutate?: (c: any) => void) => {
    const c = cfg(endpoint);
    mutate?.(c);
    const p = join(dir, name);
    writeFileSync(p, YAML.stringify(c));
    return p;
  };
  const configPath = writeConfig("verifier.yaml", `http://127.0.0.1:${port}`);
  const verifier = new CredentialVerifier(loadConfig(configPath));

  const x5c = [derB64(leaf.cert), derB64(ica.cert)];
  const sign = (cred: Record<string, unknown> = professionalLicence(ISSUER), header: Record<string, unknown> = {}, key = leaf.keys.privateKey) =>
    signVcJwt(cred, key, { kid: `${ISSUER}#key-1`, x5c, ...header });

  return {
    dir,
    root,
    ica,
    leaf,
    oldRoot,
    rogueRoot,
    x5c,
    verifier,
    configPath,
    writeConfig,
    sign,
    trqpUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((ok) => server.close(() => ok())),
  };
}

export type Env = Awaited<ReturnType<typeof makeEnv>>;

export async function makeListSigner(name = "CN=Test Trust List Signer") {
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
export type Signer = Awaited<ReturnType<typeof makeListSigner>>;

/** Signs like trust-list-c2pa (compact JWS, ES384). WebCrypto directly, so legacy `crit: ["sigT"]` headers can be produced too. */
export async function signList(payload: string, signer: Signer, header: Record<string, unknown> = {}, headerCert = signer.cert) {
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

const noNetwork = () => Promise.reject(new Error("no network in tests"));

/** The registries of config/verifier.utopia.yaml, from the list as published on 31 December 2026 (sequence 2), and as of then. */
export function utopiaRegistries(config: VerifierConfig) {
  const registryList = { ...config.trqp.registryList!, source: join(REPO, "tests/fixtures") };
  return createRegistryDirectory({ ...config, trqp: { registryList } }, noNetwork, () => new Date("2027-01-02T00:00:00Z"));
}
