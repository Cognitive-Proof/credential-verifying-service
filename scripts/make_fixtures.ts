/**
 * Writes throwaway example material for the default config and the CLI:
 *   config/trust/certs/example-root.pem, config/trust/entries/example-root.yaml   (mock trust list)
 *   config/dids/member.example.json                                              (static DID document)
 *   examples/trqp-grants.json                                                   (grants for scripts/dev_trqp.ts)
 *   examples/*.jwt                                                              (credentials, one per outcome)
 * Re-running replaces all keys and credentials.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import YAML from "yaml";
import { derB64, didWebDocument, makeIntermediate, makeLeaf, makeRoot, professionalLicence, signVcJwt } from "./pki.js";

const REPO = resolve(import.meta.dirname, "..");
const ISSUER = "did:web:member.example";
const TYPE_ID = "https://org.example/credentials/ProfessionalLicence/v1";

for (const d of ["config/trust/certs", "config/trust/entries", "config/dids", "examples"]) mkdirSync(join(REPO, d), { recursive: true });

const root = await makeRoot("CN=Example CAWG Root (TEST), O=Example Org");
const ica = await makeIntermediate("CN=Example CAWG Issuing CA (TEST), O=Example Org", root);
const leaf = await makeLeaf("CN=Member Example Agent, O=Member Example", ica);
const otherSan = await makeLeaf("CN=Member Example Agent, O=Member Example", ica, { keys: leaf.keys, sanUri: "https://other.example" });

writeFileSync(join(REPO, "config/trust/certs/example-root.pem"), root.cert.toString("pem"));
writeFileSync(
  join(REPO, "config/trust/entries/example-root.yaml"),
  "# Same format as trust-list-c2pa entries/<list>/*.yaml. Throwaway test CA.\n" +
    YAML.stringify({
      name: "Example CAWG Root (TEST)",
      info_uri: "https://org.example/trust",
      services: [{ cert: "certs/example-root.pem", status_history: [{ status: "trusted", since: "2025-01-01T00:00:00Z" }] }],
    }),
);
writeFileSync(join(REPO, "config/dids/member.example.json"), JSON.stringify(await didWebDocument(ISSUER, leaf.keys.publicKey), null, 2) + "\n");

writeFileSync(
  join(REPO, "examples/trqp-grants.json"),
  JSON.stringify(
    [
      {
        id: "g-member-1",
        entity_id: ISSUER,
        authority_id: "did:web:org.example",
        action: "issue",
        resource: TYPE_ID,
        context: {},
        authorized: true,
        expires: null,
        policy_epoch: "epoch-1",
        evidence: ["example-grant"],
        reason: null,
        granted_at: "2026-01-01T00:00:00Z",
        granted_by: "admin",
        revoked_at: "2026-07-01T00:00:00Z",
        revoked_by: "admin",
        request_id: null,
      },
    ],
    null,
    2,
  ) + "\n",
);

const x5c = [derB64(leaf.cert), derB64(ica.cert)];
const sign = (cred: Record<string, unknown>, header: Record<string, unknown> = {}) =>
  signVcJwt(cred, leaf.keys.privateKey, { kid: `${ISSUER}#key-1`, x5c, ...header });

const examples: Record<string, string> = {
  "valid.jwt": await sign(professionalLicence(ISSUER)),
  "issued-after-revocation.jwt": await sign(professionalLicence(ISSUER, { validFrom: "2026-08-01T00:00:00Z" })),
  "bad-licence-class.jwt": await sign(professionalLicence(ISSUER, {}, { licenceClass: "Master" })),
  "wrong-san.jwt": await sign(professionalLicence(ISSUER), { x5c: [derB64(otherSan.cert), derB64(ica.cert)] }),
  "no-x5c.jwt": await signVcJwt(professionalLicence(ISSUER), leaf.keys.privateKey, { kid: `${ISSUER}#key-1` }),
};
for (const [f, jwt] of Object.entries(examples)) writeFileSync(join(REPO, "examples", f), jwt + "\n");
console.log(`Wrote trust anchor, DID document, TRQP grants and ${Object.keys(examples).length} example credentials.`);
