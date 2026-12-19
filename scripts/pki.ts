/**
 * Test PKI and credential factory, shared by the test suite and scripts/make_fixtures.ts.
 * Everything here is throwaway test material.
 */
import { webcrypto } from "node:crypto";
import * as x509 from "@peculiar/x509";
import { CompactSign, exportJWK } from "jose";

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const subtle = webcrypto.subtle;
const ED = { name: "Ed25519" } as const;
const EKU_DOCUMENT_SIGNING = "1.3.6.1.5.5.7.3.36";

export interface KeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

export async function edKeys(): Promise<KeyPair> {
  return (await subtle.generateKey(ED, true, ["sign", "verify"])) as unknown as KeyPair;
}

let serial = 1;
const nextSerial = () => (serial++).toString(16).padStart(2, "0");

export interface CertOptions {
  notBefore?: Date;
  notAfter?: Date;
}

export async function makeRoot(name: string, opts: CertOptions = {}) {
  const keys = await edKeys();
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: nextSerial(),
    name,
    notBefore: opts.notBefore ?? new Date("2025-01-01T00:00:00Z"),
    notAfter: opts.notAfter ?? new Date("2035-01-01T00:00:00Z"),
    keys: keys as any,
    signingAlgorithm: ED,
    extensions: [
      new x509.BasicConstraintsExtension(true, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
    ],
  });
  return { cert, keys };
}

export async function makeIntermediate(name: string, issuer: { cert: x509.X509Certificate; keys: KeyPair }, opts: CertOptions & { ca?: boolean } = {}) {
  const keys = await edKeys();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: nextSerial(),
    subject: name,
    issuer: issuer.cert.subject,
    notBefore: opts.notBefore ?? new Date("2025-01-01T00:00:00Z"),
    notAfter: opts.notAfter ?? new Date("2034-01-01T00:00:00Z"),
    publicKey: keys.publicKey as any,
    signingKey: issuer.keys.privateKey as any,
    signingAlgorithm: ED,
    extensions: [
      new x509.BasicConstraintsExtension(opts.ca ?? true, 0, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
    ],
  });
  return { cert, keys };
}

export interface LeafOptions extends CertOptions {
  sanUri?: string | null;
  eku?: string[];
  keyUsage?: number;
  keys?: KeyPair;
}

/** CAWG `agent` profile leaf: SAN URI = service origin, EKU documentSigning, digitalSignature. */
export async function makeLeaf(name: string, issuer: { cert: x509.X509Certificate; keys: KeyPair }, opts: LeafOptions = {}) {
  const keys = opts.keys ?? (await edKeys());
  const extensions: x509.Extension[] = [
    new x509.BasicConstraintsExtension(false, undefined, true),
    new x509.KeyUsagesExtension(opts.keyUsage ?? x509.KeyUsageFlags.digitalSignature, true),
    new x509.ExtendedKeyUsageExtension(opts.eku ?? [EKU_DOCUMENT_SIGNING], false),
  ];
  if (opts.sanUri !== null) {
    extensions.push(new x509.SubjectAlternativeNameExtension([{ type: "url", value: opts.sanUri ?? "https://member.example" }], false));
  }
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: nextSerial(),
    subject: name,
    issuer: issuer.cert.subject,
    notBefore: opts.notBefore ?? new Date("2026-01-01T00:00:00Z"),
    notAfter: opts.notAfter ?? new Date("2027-12-31T00:00:00Z"),
    publicKey: keys.publicKey as any,
    signingKey: issuer.keys.privateKey as any,
    signingAlgorithm: ED,
    extensions,
  });
  return { cert, keys };
}

export function derB64(cert: x509.X509Certificate): string {
  return Buffer.from(cert.rawData).toString("base64");
}

export async function didWebDocument(did: string, publicKey: CryptoKey, opts: { inAssertion?: boolean } = {}) {
  const jwk = await exportJWK(publicKey);
  const vmId = `${did}#key-1`;
  return {
    "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
    id: did,
    verificationMethod: [{ id: vmId, type: "JsonWebKey2020", controller: did, publicKeyJwk: jwk }],
    assertionMethod: opts.inAssertion === false ? [] : [vmId],
    authentication: [vmId],
  };
}

export function professionalLicence(issuer: string, overrides: Record<string, unknown> = {}, subject: Record<string, unknown> = {}) {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://org.example/contexts/ProfessionalLicence/v1.jsonld"],
    type: ["VerifiableCredential", "ProfessionalLicence"],
    issuer,
    validFrom: "2026-05-01T12:00:00Z",
    credentialSubject: {
      id: "did:example:holder-123",
      licenceClass: "Professional",
      licenceNumber: "PL-123456",
      holderName: "Alex Example",
      ...subject,
    },
    ...overrides,
  };
}

export async function signVcJwt(
  credential: Record<string, unknown>,
  privateKey: CryptoKey,
  header: Record<string, unknown>,
): Promise<string> {
  return new CompactSign(new TextEncoder().encode(JSON.stringify(credential)))
    .setProtectedHeader({ alg: "EdDSA", typ: "vc+jwt", ...header } as any)
    .sign(privateKey);
}

export { EKU_DOCUMENT_SIGNING };
