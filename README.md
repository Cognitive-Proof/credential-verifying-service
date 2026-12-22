# credential-verifying-service

Verifies a W3C Verifiable Credential (a VC-JWT, or a JSON-LD credential with an embedded Linked Data proof) in the CAWG trust system, following the CAWG
Credential Governance and Trust Framework proposal (Dec 2026). See [PLAN.md](PLAN.md) for the design.

Each credential goes through these checks, and every check reports its own result:

| Stage | Question | How |
|---|---|---|
| identify | Is this a credential type the verifier knows? | `type` + `@context` matched against `config/verifier.yaml` |
| proof | Is the signature valid? | issuer DID (did:web / did:key) → `assertionMethod` key → JWS verify, or the embedded proof (`Ed25519Signature2018`, `Ed25519Signature2020`) with contexts and the DID document from a locked loader |
| authorization | Was the issuer allowed to issue this type at issuance time? | TRQP `POST /authorization` with `context.time` |
| conformance | Is the data correct? | JSON-LD → RDF (pinned contexts only) → SHACL shape applied to the credential node |
| trustList | Is the signer on the trust list? | JWS `x5c` (for a JSON-LD proof: `x5c` on the DID document's verification method with the signing key) leaf key = signing key, SAN URI = did:web origin, chain to a trust anchor, EKU `documentSigning`, anchor trusted at issuance time |
| validity | Is it within `validFrom` / `validUntil` (VC 1.1: `issuanceDate` / `expirationDate`)? | clock with configurable skew |

All stages run even when one fails, so one call shows everything that's wrong. A stage that needs
a failed stage's output is `skipped` and names that stage. Each failure has a code, a
plain-English message and the evidence:

```
✗ Issuer authorization (TRQP)        FAIL  [ISSUER_NOT_AUTHORIZED]
    did:web:member.example was not authorized by did:web:org.example to issue Professional Licence
    (https://org.example/credentials/ProfessionalLicence/v1) at 2026-08-01T00:00:00.000Z:
    the issuer's grant had been revoked by that time.
    reason: revoked
    evidence: ["grant:g-member-1","example-grant"]
✗ Data conformance (SHACL)           FAIL  [SHACL_VIOLATION]
    credentialSubject.licenceClass: "Master" is not one of Professional, Associate, Student.
```

Statuses are `pass`, `fail`, `indeterminate` (for example, the TRQP registry is unreachable: unknown, not
denied) and `skipped`. `verified` is true only when every stage passes.

**Out of scope:** trusted timestamps. An upstream service validates them and passes the
established time as `issuanceTime`. Without it, the credential's `validFrom` (then JWT `iat`) is
used. The report's `timeSource` says which one.

## Quick start

```bash
npm install
npm run fixtures        # throwaway test CA, DID document, TRQP grants, example credentials
npm run dev:trqp        # local TRQP registry on :5050 (cawg-trqp + time-aware admin policy service)
```

In another terminal:

```bash
npm run verify -- examples/valid.jwt
npm run verify -- examples/issued-after-revocation.jwt
npm run verify -- examples/valid.jwt --issuance-time 2026-07-15T00:00:00Z --json
npm run verify -- examples/valid.jwt -c config/verifier.etsi.yaml   # live signed list: SIGNER_NOT_ON_TRUST_LIST (test CA not listed)
npm run serve           # HTTP on :8080
```

## HTTP API

```
GET  /health
GET  /credential-types
POST /verify        { "jwt": "<VC-JWT>", "issuanceTime"?: "<RFC 3339>" }     ?failFast=true
POST /verify        { "credential": { <JSON-LD credential with proof> }, "issuanceTime"?: … }
```

The CLI takes either: a file that starts with `{` is a JSON-LD credential.

### Utopia World

[config/verifier.utopia.yaml](config/verifier.utopia.yaml) is the configuration deployed at
`https://verify.utopia-world.dev`: AUTRA's membership card (issued by `did:web:autra.utopia-world.dev` over
DIDComm v2, `Ed25519Signature2018`), authorized by the Utopia Performers Registry, with the signer certificate
chaining to the Utopia CAWG root (trusted directly until Utopia's signed list is published).

```bash
npm run verify -- -c config/verifier.utopia.yaml tests/fixtures/autra-card.json
docker build -t credential-verifying-service . && docker run -p 8080:8080 -e VERIFIER_CONFIG=config/verifier.utopia.yaml credential-verifying-service
```

`/verify` returns 200 with the report whether or not the credential verified. A 400 means the
request itself was malformed.

## Configuration: `config/verifier.yaml`

This file is the only place that defines what the verifier understands. It is checked against
[schemas/config.schema.json](schemas/config.schema.json) at startup, and any error stops startup with
the file and setting named.

- **credentialTypes:** for each type: `vcType` (term), `typeIri` (expanded IRI), the pinned
  JSON-LD context (`url`, `file`, `sha256`), the pinned SHACL shape (`file`, `sha256`, `shapeIri` of
  the root `sh:NodeShape`), the governing `authority`, and the TRQP `action`/`resource`.
- **contexts:** base contexts every credential may use (the W3C VC v2 context is included).
  Contexts are never fetched at runtime. A credential that uses an unpinned context fails with `CONTEXT_NOT_ALLOWED`.
- **trqp.registries:** which TRQP endpoint answers for which authority.
- **trustList:** two providers. Both keep each anchor's status history, so trust is judged at issuance time.
  - `mode: mock` reads trust-list-c2pa style entries (`entries/*.yaml` + PEM files, including
    `status_history`), so entries can be copied from that repo.
  - `mode: etsi` loads a signed ETSI TS 119 602 list published by trust-list-c2pa (for example
    `CAWG-IDENTITY-TRUST-LIST.jws`) from a URL or a local directory. It runs all nine checks from
    trust-list-c2pa's `docs/CONSUMERS.md`:
    1. ES384 only.
    2. The `iat` / legacy `sigT` signing time.
    3. `x5c` and `x5t#S256` match the **pinned** signer certificate.
    4. The pinned certificate is valid at the signing time and now.
    5. The signature verifies.
    6. The `SchemeName` is the expected list.
    7. The published `.json` equals the signed payload (`compareJson`).
    8. The list is not past `NextUpdate`.
    9. No rollback below the highest sequence accepted (`minSequence`, plus `stateFile` across restarts).

    The list is refreshed every `refreshSeconds`. If a refresh fails, the last verified list is used until
    its `NextUpdate`, then the provider fails closed. A list that can't be loaded or fails a check makes
    the trust-list stage `indeterminate` (`TRUST_LIST_UNAVAILABLE` / `TRUST_LIST_INVALID` with the
    check number / `TRUST_LIST_STALE`).
    [config/verifier.etsi.yaml](config/verifier.etsi.yaml) points at the live dev CAWG identity list,
    with the signer pinned from trust-list-c2pa (SHA-256 `35:18:62:…:21:E0`).
  - `requiredEku` and `checkAtVerificationTime` apply to both.
- **proof:** accepted algorithms, DID methods, clock skew, and optional static DID documents.

Published definitions are immutable. If a context or shape changes, add a new version with a new
`id` and URL. Don't re-pin the old one: the digest check exists to catch exactly that.

### Adding a credential type

1. Put the context in `config/contexts/` and the shape in `config/shapes/`.
2. Run `shasum -a 256` on both and add a `credentialTypes` entry.
3. Make sure its `authority` has a `trqp.registries` entry.

## Error codes

| Stage | Codes |
|---|---|
| identify | `MALFORMED_CREDENTIAL`, `UNKNOWN_CREDENTIAL_TYPE`, `CONTEXT_MISMATCH`, `AMBIGUOUS_CREDENTIAL_TYPE` |
| proof | `DID_RESOLUTION_FAILED`, `DID_METHOD_NOT_SUPPORTED`, `VERIFICATION_METHOD_NOT_FOUND`, `KEY_NOT_AUTHORIZED_FOR_ASSERTION`, `KID_NOT_ISSUER`, `UNSUPPORTED_KEY`, `ALG_NOT_ACCEPTED`, `KEY_ALG_MISMATCH`, `ISSUER_MISMATCH`, `SIGNATURE_INVALID` |
| authorization | `ISSUER_NOT_AUTHORIZED` (reason `no_matching_policy` / `revoked` / `expired` / `not_yet_granted`), `TRQP_UNREACHABLE`, `TRQP_BAD_RESPONSE`, `INVALID_ISSUANCE_TIME` |
| conformance | `CONTEXT_NOT_ALLOWED`, `JSONLD_EXPANSION_FAILED`, `SHAPE_NOT_APPLIED`, `SHACL_VIOLATION` |
| trustList | `SIGNER_CERT_MISSING`, `CERT_PARSE_FAILED`, `SIGNER_KEY_CERT_MISMATCH`, `CERT_SUBJECT_MISMATCH`, `CHAIN_INVALID`, `SIGNER_NOT_ON_TRUST_LIST`, `CERT_EXPIRED`, `CERT_NOT_YET_VALID`, `CERT_USAGE_INVALID`, `SIGNER_ANCHOR_UNTRUSTED_AT_TIME`, `SIGNER_CERT_UNVERIFIED`, `INVALID_ISSUANCE_TIME`, `TRUST_LIST_UNAVAILABLE`, `TRUST_LIST_INVALID`, `TRUST_LIST_STALE` |
| validity | `CREDENTIAL_NOT_YET_VALID`, `CREDENTIAL_EXPIRED`, `MALFORMED_CREDENTIAL` |

## Development

```bash
npm test            # 58 tests: real in-process TRQP registry, generated PKI, locally signed ETSI lists
npm run typecheck
npm run build       # dist/, bin: verify-credential, plus dist/server.js
```

## Not in this version

`credentialStatus` status lists, Data Integrity proofs, TRQP response caching, and a signed
trusted-registry list.
