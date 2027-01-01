/**
 * Loads config/verifier.yaml: validates it against schemas/config.schema.json, resolves
 * relative paths against the config file's directory, checks the SHA-256 of every pinned
 * context and shape, and parses the shapes. Any problem stops startup with a ConfigError
 * that says which file and which setting is wrong.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as Ajv2020Mod from "ajv/dist/2020.js";
import * as addFormatsMod from "ajv-formats";
import { Parser, Store, DataFactory } from "n3";
import YAML from "yaml";

const Ajv2020 = ((Ajv2020Mod as any).default ?? Ajv2020Mod) as any;
const addFormats = ((addFormatsMod as any).default ?? addFormatsMod) as any;

export class ConfigError extends Error {}

/** A list signed by a pinned signer: src/trustlist/signed.ts. */
export interface SignedListConfig {
  source: string;
  list: string;
  pinnedSigner: string;
  pinnedSignerSha256?: string;
  minSequence: number;
  stateFile?: string;
  refreshSeconds: number;
  compareJson: boolean;
}

export interface RegistryConfig {
  authority: string;
  endpoint: string;
  timeoutMs: number;
}

export interface CredentialTypeConfig {
  id: string;
  name: string;
  /** Which of trqp.registries governs the type. Unset when a registry list says so instead. */
  authority?: string;
  vcType: string;
  typeIri: string;
  context: { url: string; file: string; sha256: string };
  shape: { file: string; sha256: string; shapeIri: string };
  trqp: { action: string; resource: string };
  /** The credential must carry a BitstringStatusListEntry for revocation. */
  requireStatus: boolean;
  /** Parsed shapes graph (loaded once at startup). */
  shapes: Store;
}

export interface VerifierConfig {
  /** Absolute path of the config file. */
  path: string;
  /** One of the two: registries named here, or the signed list that names them. */
  trqp: { registries?: RegistryConfig[]; registryList?: SignedListConfig & { type: string; timeoutMs: number } };
  trustList: {
    mode: "mock" | "etsi";
    mock?: { entries: string; baseDir: string };
    etsi?: SignedListConfig & { schemeName: string };
    requiredEku: string[];
    checkAtVerificationTime: boolean;
  };
  proof: {
    /** Embedded (Linked Data) proof types accepted on JSON-LD credentials. */
    acceptedProofTypes: string[];
    /** Cryptosuites accepted when a credential's proof type is DataIntegrityProof. */
    acceptedCryptosuites: string[];
    acceptedAlgs: string[];
    didMethods: Array<"web" | "key">;
    clockSkewSeconds: number;
    /** DID -> parsed DID document, from proof.didDocuments. */
    didDocuments: Record<string, Record<string, unknown>>;
  };
  /** Fetching Bitstring Status Lists. */
  status: { timeoutMs: number; maxResponseBytes: number; maxListBytes: number };
  /** URL -> parsed JSON-LD context document: the only contexts the JSON-LD loader will return. */
  contexts: Map<string, unknown>;
  credentialTypes: CredentialTypeConfig[];
}

const here = dirname(fileURLToPath(import.meta.url));
const SCHEMA_PATH = resolve(here, "..", "schemas", "config.schema.json");
const SIGNED_LIST_DEFAULTS = { minSequence: 0, refreshSeconds: 3600, compareJson: false };
const SH_NODE_SHAPE = "http://www.w3.org/ns/shacl#NodeShape";
const RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function readPinned(baseDir: string, file: string, expected: string, what: string): Buffer {
  const path = isAbsolute(file) ? file : resolve(baseDir, file);
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch (e) {
    throw new ConfigError(`${what}: cannot read ${path}: ${(e as Error).message}`);
  }
  const actual = sha256(bytes);
  if (actual !== expected) {
    throw new ConfigError(
      `${what}: SHA-256 of ${path} is ${actual}, but the config pins ${expected}. ` +
        `Published definitions are immutable: a changed file needs a new version, not a new digest.`,
    );
  }
  return bytes;
}

function parseJson(bytes: Buffer, what: string): unknown {
  try {
    return JSON.parse(bytes.toString("utf8"));
  } catch (e) {
    throw new ConfigError(`${what}: not valid JSON: ${(e as Error).message}`);
  }
}

export function resolvePath(config: VerifierConfig, p: string): string {
  return isAbsolute(p) ? p : resolve(dirname(config.path), p);
}

export function loadConfig(configPath: string): VerifierConfig {
  const path = resolve(configPath);
  const baseDir = dirname(path);
  let raw: any;
  try {
    raw = YAML.parse(readFileSync(path, "utf8"));
  } catch (e) {
    throw new ConfigError(`Cannot read config ${path}: ${(e as Error).message}`);
  }

  const ajv = new Ajv2020({ allErrors: true, useDefaults: true, strict: false });
  addFormats(ajv);
  const validate = ajv.compile(JSON.parse(readFileSync(SCHEMA_PATH, "utf8")));
  if (!validate(raw)) {
    const errs = (validate.errors ?? [])
      .map((e: any) => `  ${e.instancePath || "(root)"} ${e.message}${e.params?.additionalProperty ? `: ${e.params.additionalProperty}` : ""}`)
      .join("\n");
    throw new ConfigError(`Config ${path} is invalid:\n${errs}`);
  }
  raw.proof ??= {};
  raw.proof.acceptedAlgs ??= ["EdDSA", "ES256", "ES384"];
  raw.proof.acceptedProofTypes ??= ["Ed25519Signature2018", "Ed25519Signature2020", "DataIntegrityProof"];
  raw.proof.acceptedCryptosuites ??= ["ecdsa-sd-2023"];
  raw.proof.didMethods ??= ["web", "key"];
  raw.proof.clockSkewSeconds ??= 300;
  raw.status = { timeoutMs: 5000, maxResponseBytes: 1024 * 1024, maxListBytes: 2 * 1024 * 1024, ...raw.status };
  raw.trustList.requiredEku ??= ["1.3.6.1.5.5.7.3.36"];
  raw.trustList.checkAtVerificationTime ??= true;
  for (const r of raw.trqp.registries ?? []) r.timeoutMs ??= 3000;
  if (raw.trqp.registryList) raw.trqp.registryList = { ...SIGNED_LIST_DEFAULTS, timeoutMs: 3000, ...raw.trqp.registryList };

  if (raw.trustList.mode === "mock" && !raw.trustList.mock) {
    throw new ConfigError(`Config ${path}: trustList.mode is "mock" but trustList.mock is missing`);
  }
  if (raw.trustList.mode === "etsi") {
    if (!raw.trustList.etsi) throw new ConfigError(`Config ${path}: trustList.mode is "etsi" but trustList.etsi is missing`);
    raw.trustList.etsi = { ...SIGNED_LIST_DEFAULTS, ...raw.trustList.etsi };
  }

  // Contexts: base + one per credential type. Same URL twice must be the same file.
  const contexts = new Map<string, unknown>();
  const addContext = (c: { url: string; file: string; sha256: string }, what: string) => {
    const doc = parseJson(readPinned(baseDir, c.file, c.sha256, what), what);
    if (contexts.has(c.url) && JSON.stringify(contexts.get(c.url)) !== JSON.stringify(doc)) {
      throw new ConfigError(`${what}: context ${c.url} is configured twice with different content`);
    }
    contexts.set(c.url, doc);
  };
  for (const c of raw.contexts) addContext(c, `contexts[${c.url}]`);

  const registries: RegistryConfig[] | undefined = raw.trqp.registries;
  const ids = new Set<string>();
  const credentialTypes: CredentialTypeConfig[] = raw.credentialTypes.map((t: any, i: number) => {
    const what = `credentialTypes[${i}] (${t.id})`;
    if (ids.has(t.id)) throw new ConfigError(`${what}: duplicate credential type id`);
    ids.add(t.id);
    addContext(t.context, `${what}.context`);
    if (!registries) {
      if (t.authority) throw new ConfigError(`${what}: remove authority: trqp.registryList says which registry governs each type`);
    } else if (!registries.some((r) => r.authority === t.authority)) {
      throw new ConfigError(`${what}: no trqp.registries entry for authority ${t.authority}`);
    }
    const ttl = readPinned(baseDir, t.shape.file, t.shape.sha256, `${what}.shape`).toString("utf8");
    const shapes = new Store();
    try {
      shapes.addQuads(new Parser({ baseIRI: t.shape.shapeIri }).parse(ttl));
    } catch (e) {
      throw new ConfigError(`${what}.shape: Turtle parse error in ${t.shape.file}: ${(e as Error).message}`);
    }
    const isNodeShape = shapes.has(
      DataFactory.quad(DataFactory.namedNode(t.shape.shapeIri), DataFactory.namedNode(RDF_TYPE), DataFactory.namedNode(SH_NODE_SHAPE)),
    );
    if (!isNodeShape) {
      throw new ConfigError(`${what}.shape: ${t.shape.shapeIri} is not declared as a sh:NodeShape in ${t.shape.file}`);
    }
    return { ...t, requireStatus: t.requireStatus ?? false, shapes };
  });

  const didDocuments: Record<string, Record<string, unknown>> = {};
  for (const [did, file] of Object.entries<string>(raw.proof.didDocuments ?? {})) {
    const p = isAbsolute(file) ? file : resolve(baseDir, file);
    let bytes: Buffer;
    try {
      bytes = readFileSync(p);
    } catch (e) {
      throw new ConfigError(`proof.didDocuments[${did}]: cannot read ${p}: ${(e as Error).message}`);
    }
    didDocuments[did] = parseJson(bytes, `proof.didDocuments[${did}]`) as Record<string, unknown>;
  }

  return {
    path,
    trqp: raw.trqp,
    trustList: raw.trustList,
    proof: { ...raw.proof, didDocuments },
    status: raw.status,
    contexts,
    credentialTypes,
  };
}
