# credential-verifying-service — Plan

A TypeScript (Node ≥ 20) service that verifies a W3C Verifiable Credential under the CAWG
Credential Governance framework (see `CAWG-Credential-Governance-Framework.md`, 19 Dec 2026).

Each credential goes through four checks, always in this order:

1. **Proof**: verify the W3C VC signature the normal way.
2. **Authorization (TRQP)**: was the issuer authorized to issue this credential type at issuance time?
3. **Conformance (SHACL)**: does the credential data satisfy the ORG's shape?
4. **Trust list**: is the signer anchored in the trust list?

Every stage returns its own result. A failure says **which stage failed, what was checked, why,
and the evidence** (for example the TRQP reason, the SHACL focus node/path/message, or which
certificate in the chain failed). The framework says conformance, authenticity, authorization and
trust are separate questions (§9), so the report never folds them into one boolean without also
showing each part.

---

## 1. Stack

Same stack as `cawg-trqp-verifier-ts`, so the two fit together and can share types.

| Concern | Choice |
|---|---|
| Language / runtime | TypeScript, ESM, Node ≥ 20 |
| HTTP | Express (same as the TRQP service) |
| CLI | commander (`verify-credential <file>`) |
| VC proof | `jose` for VC-JOSE (`application/vc+jwt`). Data Integrity (`eddsa-rdfc-2022`) comes second, through `@digitalbazaar/vc` + `jsonld`, behind the same interface |
| JSON-LD → RDF | `jsonld` (toRDF, URDNA2015) with a **locked document loader** (only configured contexts, never the network) |
| SHACL | `rdf-validate-shacl` + `n3` (Turtle parser) + `@rdfjs/dataset` |
| DID resolution | `did-resolver` + `web-did-resolver` + `key-did-resolver` (did:web, did:key) |
| X.509 (trust list) | `@peculiar/x509` |
| Config validation | `ajv` (JSON Schema for the config file) |
| Tests | vitest |
| TRQP | `@cognitiveproof/cawg-trqp` (HTTP client to its `POST /authorization`, plus its `MockTRQPService` / `AdminPolicyService` in tests) |

## 2. Configuration: what the service understands

One file the user edits: `config/verifier.yaml`, checked against `schemas/config.schema.json` at
startup. If the file is invalid, startup fails with a clear message. The verifier accepts **only**
credential types listed in this file. Any other type fails at stage 0 (`UNKNOWN_CREDENTIAL_TYPE`),
so an issuer can never point the verifier at a schema of its own choosing (framework §4).

```yaml
# config/verifier.yaml
trqp:
  mode: http                     # http | mock
  registries:                    # stands in for the "trusted registry list" (§6) for now
    - authority: did:web:org.example
      endpoint: http://localhost:5000
      timeoutMs: 3000

trustList:
  mode: mock                     # mock | etsi
  mock:
    anchors: config/trust/mock-anchors/   # PEM roots, or a list of trusted DIDs
  etsi:
    url: https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1/latest/C2PA-TRUST-LIST.jws
    pinnedSigner: config/trust/list-signer.pem
    schemeName: C2PA Trust List (DEV)
    minSequence: 4

proof:
  acceptedFormats: [vc-jwt]      # later: data-integrity
  acceptedAlgs: [EdDSA, ES256, ES384]
  didMethods: [did:web, did:key]
  clockSkewSeconds: 300

credentialTypes:
  - id: https://org.example/credentials/ProfessionalLicence/v1
    name: Professional Licence
    authority: did:web:org.example
    vcType: ProfessionalLicence              # must appear in the credential's `type`
    context:
      url: https://org.example/contexts/ProfessionalLicence/v1.jsonld
      file: config/contexts/ProfessionalLicence-v1.jsonld
      sha256: "…"                             # checked on load (integrity, §4)
    shape:
      file: config/shapes/ProfessionalLicence-v1.ttl
      sha256: "…"
      targetNode: credential                  # validate the credential root, not "whatever matched"
    trqp:
      action: issue
      resource: https://org.example/credentials/ProfessionalLicence/v1
```

How the files are laid out:

```
config/
  verifier.yaml
  contexts/   *.jsonld   (local copies of immutable contexts, plus the W3C VC v2 context)
  shapes/     *.ttl
  trust/      mock anchors, pinned list-signer cert
```

The ORG's definitions are immutable (§4, §8), so the config uses local, digest-pinned copies. The
service never fetches contexts or shapes at runtime. A remote definition registry can be added
later without changing the pipeline.

## 3. Verification pipeline

```
input VC (JWT or JSON-LD)
  │
  ├─ 0. Identify     → match `type` + context against credentialTypes  (UNKNOWN_CREDENTIAL_TYPE)
  ├─ 1. Proof        → resolve issuer DID, verify signature, check alg/kid/format
  ├─ 2. TRQP         → authorization(issuer, authority, action, resource, {time: issuanceTime})
  ├─ 3. SHACL        → expand with locked loader → RDF → validate the credential root against the shape
  ├─ 4. Trust list   → signer key/cert chains to a trusted anchor
  └─ 5. Validity     → validFrom/validUntil, credentialStatus (later)
        │
        └─ report
```

By default **every stage runs, even after a failure**, so one call shows everything that is
wrong. A stage that needs input from a failed stage reports `skipped` and names the stage it
depended on. For example, TRQP needs a resolved issuer, so it is skipped if parsing failed. A
`failFast: true` option stops at the first failure.

### Stage details and error codes

**0. Identify.** Read the `type` and `@context`. Find exactly one configured credential type.
Codes: `MALFORMED_CREDENTIAL`, `UNKNOWN_CREDENTIAL_TYPE`, `AMBIGUOUS_CREDENTIAL_TYPE`,
`CONTEXT_MISMATCH` (the credential uses a context URL that isn't the configured version).

**1. Proof.** Decode the JWS/VC-JWT, resolve `issuer` (did:web / did:key), and select the
verification method by `kid`. The method must be in `assertionMethod`. Verify the signature and
check that `iss` matches `issuer`.
Codes: `DID_RESOLUTION_FAILED` (with HTTP status / resolver error), `VERIFICATION_METHOD_NOT_FOUND`,
`KEY_NOT_AUTHORIZED_FOR_ASSERTION`, `ALG_NOT_ACCEPTED`, `SIGNATURE_INVALID`, `ISSUER_MISMATCH`.

**2. TRQP authorization.** Query the registry for the credential type's authority, as set in the
config (never an endpoint the credential supplies):
`POST /authorization { entity_id: issuer, authority_id, action, resource, context: { time } }`.
The admin plugin's `AdminPolicyService` already answers point-in-time queries
(`not_yet_granted` / `revoked` / `expired`), which gives the historical semantics of §5.1.
**Issuance time:** trusted timestamps are **out of scope**. An upstream service validates them
before calling this one. This service uses the `issuanceTime` from the request if the upstream
supplies one. Otherwise it uses the credential's `validFrom` (or JWT `iat`). The report records
which source it used (`timeSource`), and this time is used for the TRQP query and the certificate
checks.
- If the registry can't be reached and there is no cache, the result is `indeterminate`, **not** a denial.

Codes: `ISSUER_NOT_AUTHORIZED` (with the reason: `no_matching_policy` | `revoked` | `expired` |
`not_yet_granted`, plus `evidence` / grant id), `TRQP_UNREACHABLE`, `TRQP_BAD_RESPONSE`,
`AUTHORIZATION_INDETERMINATE`.

**3. SHACL.** Expand the credential with the locked loader. An unknown context fails here rather
than being fetched. Convert to RDF, find the credential root node, check it has the expected
`rdf:type`, and validate. Per §4.1, a report with **no focus nodes counts as a failure**
(`SHAPE_NOT_APPLIED`). Each violation is reported with its `focusNode`, `path`, `value`,
`sourceConstraintComponent` and `message`, written in plain words, for example
`credentialSubject.licenceClass: "Master" is not one of Professional, Associate, Student`.
Codes: `CONTEXT_NOT_ALLOWED`, `JSONLD_EXPANSION_FAILED`, `SHAPE_NOT_APPLIED`, `SHACL_VIOLATION`.

**4. Signer certificate and trust list.**

The signer's certificate comes **only** from `x5c` in the credential's protected JWS header
(RFC 7515, leaf first). The signature covers the header, so the issuer committed to that chain
when signing. A credential without `x5c` fails with `SIGNER_CERT_MISSING`. Certificates are not
accepted as uploads.

Steps:
- a. Parse the `x5c` certificates, take the leaf's public key and compute its
  **JWK thumbprint (RFC 7638)**. This thumbprint is the map key, so key comparison doesn't depend
  on format (PEM/DER/JWK/multibase).
- b. **Key match:** the thumbprint of the key that actually verified the proof (stage 1) must
  equal the leaf certificate's thumbprint. Otherwise `SIGNER_KEY_CERT_MISMATCH`. Stage 1 already
  shows the DID controls the key, so this links DID → key → certificate.
- c. **Identity binding:** the leaf must name the issuer. Under the `agent` profile in
  `did-com-o-tron/docs/protocols/cawg-cert-enroll-1.0.md`, the SAN `uniformResourceIdentifier` is
  the service's origin. So for a `did:web:member.example` issuer, the SAN must be
  `https://member.example` (the did:web host). Otherwise `CERT_SUBJECT_MISMATCH`. Without this
  check, anyone holding *any* trusted certificate could sign credentials as any issuer.
- d. **Certificate validity:** build the chain to a trust-list anchor (`@peculiar/x509`), check
  signatures, `notBefore`/`notAfter` at issuance time and at now, `basicConstraints`, `keyUsage`
  (digitalSignature), and EKU `documentSigning` (1.3.6.1.5.5.7.3.36), as the enrollment profile issues it. Revocation (OCSP/CRL) comes later.
- e. **Anchor trusted at issuance time** (`status_history`, like TRQP's historical check).

Cache: a `thumbprint → { chain, anchor, validUntil }` map of certificates that already passed
validation, so repeat issuers skip chain building until the earliest `notAfter` or the next
trust-list update. The cache is an optimization only: the key match (b) runs on every request.

- *Mock (v1):* a directory of PEM anchors.
- *ETSI (v2):* use `trust-list-c2pa`'s Node verification
  (`docs/examples/verify.mjs`: all nine checks, i.e. pinned signer, ES384, `iat`, SchemeName,
  NextUpdate, sequence rollback). Read the `status_history` for long-term validation: was the
  anchor `trusted` at issuance time? This mirrors the TRQP historical logic.

Codes: `SIGNER_CERT_MISSING`, `CERT_PARSE_FAILED`, `SIGNER_KEY_CERT_MISMATCH` (both thumbprints shown),
`CERT_SUBJECT_MISMATCH` (SAN vs issuer), `CERT_EXPIRED` / `CERT_NOT_YET_VALID` (which cert, which
time), `CERT_USAGE_INVALID`, `CHAIN_INVALID` (which link failed, and why), `SIGNER_NOT_ON_TRUST_LIST`,
`SIGNER_ANCHOR_UNTRUSTED_AT_TIME`, `TRUST_LIST_INVALID` (which of the nine checks failed), `TRUST_LIST_STALE`.

**5. Validity.** `validFrom` / `validUntil` against now ± skew. `credentialStatus` (Bitstring
Status List) waits for v2, alongside the status-list service.

### Report shape

```json
{
  "verified": false,
  "credentialType": "https://org.example/credentials/ProfessionalLicence/v1",
  "issuer": "did:web:member.example",
  "stages": {
    "proof":         { "status": "pass" },
    "authorization": {
      "status": "fail",
      "code": "ISSUER_NOT_AUTHORIZED",
      "message": "did:web:member.example was not authorized to issue ProfessionalLicence/v1 at 2026-08-01T00:00:00Z: grant revoked effective 2026-07-01T00:00:00Z",
      "detail": { "reason": "revoked", "queriedTime": "2026-08-01T00:00:00Z", "timeSource": "validFrom", "registry": "http://localhost:5000", "evidence": ["grant:g-123"] }
    },
    "conformance":   { "status": "pass", "detail": { "focusNodes": 1 } },
    "trustList":     { "status": "pass", "detail": { "anchor": "CN=NotSSL Example CAWG Root (TEST)" } },
    "validity":      { "status": "pass" }
  }
}
```

Status values are `pass | fail | indeterminate | skipped`. `verified` is true only when every
stage is `pass`. A relying-party policy that accepts `indeterminate` for certain stages is a later
option.

## 4. Interfaces

```
GET  /health
POST /verify             body: { "jwt": "…", "issuanceTime"?: "<RFC 3339, from the upstream timestamp service>" }
                         → report  (signer certificate is read from the JWS x5c header)
GET  /credential-types   → configured types (id, name, authority, digests)
```

CLI: `verify-credential path/to/vc.json [--config config/verifier.yaml] [--fail-fast] [--json]`
prints a ✓/✗ line for each stage, with detail for any failure.

## 5. Code layout

```
src/
  config/        load + JSON-Schema validate + digest-check contexts/shapes
  stages/
    identify.ts
    proof/       index.ts, vcJwt.ts, dataIntegrity.ts (later), didResolver.ts
    authorization.ts   (TRQP client)
    conformance.ts     (jsonld locked loader + SHACL + humanised violations)
    trustList/   index.ts (TrustListProvider interface), mock.ts, etsi.ts
    validity.ts
  pipeline.ts    runs stages, records dependencies/skips
  report.ts      types + text renderer
  http.ts  cli.ts  index.ts
config/          example config (ProfessionalLicence v1, as in the framework doc)
schemas/config.schema.json
tests/
  fixtures/      keys, DID docs, VCs (good + one per failure code)
```

## 6. Milestones

**Status (19 Dec 2026):** milestones 1–6 are done, plus the ETSI trust-list provider from milestone 7 (58 tests). The rest of milestone 7 is still open. The real
config is `config/verifier.yaml` and supersedes the sketch in section 2 (it adds `typeIri`, `shape.shapeIri` and
trust-list-c2pa style mock entries, and drops `trqp.mode`).

1. **Scaffold and config.** Repo, tsconfig, vitest, config loader + schema + digest checks, the
   example ProfessionalLicence v1 context/shape, `/health`, and an empty pipeline.
2. **Proof stage.** VC-JWT with did:key (offline) and did:web (fixtures served locally). Tests for
   each proof error code.
3. **SHACL stage.** Locked loader, root-node targeting, `SHAPE_NOT_APPLIED`, human-readable
   violations. Tests: valid, bad `licenceClass`, missing subject, wrong type, unknown context.
4. **TRQP stage.** HTTP client. Tests run against an in-process `HTTPTRQPService` +
   `AdminPolicyService` and replay the §5.1 table (authorized Jan 1, revoked Jul 1; Dec 15 / Feb 1 /
   May 1 / Jul 1 / Aug 1). Unreachable registry → `indeterminate`.
5. **Trust list (mock).** `TrustListProvider` interface, mock provider, chain building with
   `@peculiar/x509`.
6. **Report, HTTP and CLI.** Run all stages, track skips, text + JSON output, `POST /verify`.
   End-to-end tests with one fixture per failure.
7. **Later (v2):** ~~ETSI trust-list provider against `trust-list-c2pa`~~ (done: `src/trustlist/etsi.ts`); Data Integrity proofs;
   `credentialStatus`; TRQP
   response caching once TRQP defines it; a signed "trusted registry list" in place of the static
   `trqp.registries`.

## 7. Open questions

- **Signer = certificate holder (decided).** The signer's certificate comes from the JWS `x5c`
  header only. The signing key must match the certificate, the certificate must name
  the issuer DID, and it must chain to a trust-list anchor (stage 4).
- **How the certificate names the issuer:** the plan follows the `agent` enrollment profile (SAN
  URI = did:web origin). Issuers using did:key have no origin, so they need another binding or
  aren't supported for certificate-backed trust.
- **Proof format first:** VC-JWT (simpler, works with `x5c`) or Data Integrity? The plan starts with VC-JWT.
- **Timestamps (decided):** handled by an upstream service before this one is called. This service
  takes the time it is given (or `validFrom`) and doesn't judge how reliable it is.
- **TRQP action/resource vocabulary:** the plan uses `action: issue` and the versioned credential
  type URL as `resource`, as in the framework's §5 example.
