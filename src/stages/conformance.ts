/**
 * Stage 3: SHACL conformance.
 *
 * The credential is expanded to RDF with a locked document loader (only configured, digest-pinned
 * contexts; never the network). The credential root node is located by its expected type, and the
 * configured root shape is applied to that node explicitly via sh:targetNode, so a shape that
 * matches nothing can never produce an empty, "conforming" report.
 */
import jsonld from "jsonld";
import { DataFactory, Parser, Store, type Quad, type Term } from "n3";
import SHACLValidator from "rdf-validate-shacl";
import type { CredentialTypeConfig, VerifierConfig } from "../config.js";
import { StageFailure } from "../report.js";

const { namedNode, quad } = DataFactory;
const RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const SH = "http://www.w3.org/ns/shacl#";
const VC_CREDENTIAL = "https://www.w3.org/2018/credentials#VerifiableCredential";
const ROOT_IRI = "urn:credential-verifying-service:credential-root";

export interface Violation {
  /** Dotted path from the credential root, e.g. credentialSubject.licenceClass */
  path: string;
  message: string;
  value?: string;
  constraint: string;
  severity: string;
  focusNode: string;
}

export interface ConformanceOutcome {
  focusNode: string;
  shape: string;
  violations: Violation[];
}

function localName(iri: string): string {
  const m = /[#/]([^#/]+)$/.exec(iri);
  return m ? m[1] : iri;
}

function termText(t: Term | null | undefined): string {
  if (!t) return "";
  if (t.termType === "Literal") return t.value;
  if (t.termType === "NamedNode") return t.value === ROOT_IRI ? "(credential)" : t.value;
  return `_:${t.value}`;
}

function makeLoader(config: VerifierConfig, refused: string[]) {
  return async (url: string) => {
    if (config.contexts.has(url)) {
      return { contextUrl: null, documentUrl: url, document: config.contexts.get(url) };
    }
    refused.push(url);
    throw new Error(`context ${url} is not configured on this verifier`);
  };
}

/** Breadth-first search from the root to every node, to name focus nodes by their path. */
function pathsFromRoot(store: Store, root: Term): Map<string, string> {
  const key = (t: Term) => `${t.termType}:${t.value}`;
  const paths = new Map<string, string>([[key(root), ""]]);
  const queue: Term[] = [root];
  while (queue.length) {
    const node = queue.shift()!;
    const base = paths.get(key(node))!;
    for (const q of store.getQuads(node, null, null, null)) {
      if (q.object.termType === "Literal" || q.predicate.value === `${RDF}type`) continue;
      const k = key(q.object);
      if (paths.has(k)) continue;
      paths.set(k, base ? `${base}.${localName(q.predicate.value)}` : localName(q.predicate.value));
      queue.push(q.object);
    }
  }
  return paths;
}

function readList(store: Store, head: Term): Term[] {
  const out: Term[] = [];
  let node: Term | undefined = head;
  for (let guard = 0; node && node.value !== `${RDF}nil` && guard < 1000; guard++) {
    const first = store.getObjects(node, namedNode(`${RDF}first`), null)[0];
    if (first) out.push(first);
    node = store.getObjects(node, namedNode(`${RDF}rest`), null)[0];
  }
  return out;
}

function one(store: Store, s: Term | null | undefined, p: string): Term | undefined {
  return s ? store.getObjects(s as any, namedNode(`${SH}${p}`), null)[0] : undefined;
}

function friendly(shapes: Store, component: string, sourceShape: Term | undefined, valueText: string, fallback: string): string {
  const v = valueText ? `"${valueText}"` : "the value";
  switch (component) {
    case "InConstraintComponent": {
      const head = one(shapes, sourceShape, "in");
      const allowed = head ? readList(shapes, head).map(termText) : [];
      return allowed.length ? `${v} is not one of ${allowed.join(", ")}` : `${v} is not an allowed value`;
    }
    case "MinCountConstraintComponent": {
      const n = one(shapes, sourceShape, "minCount")?.value ?? "1";
      return n === "1" ? "is required but missing" : `needs at least ${n} values`;
    }
    case "MaxCountConstraintComponent": {
      const n = one(shapes, sourceShape, "maxCount")?.value ?? "?";
      return `allows at most ${n} value${n === "1" ? "" : "s"}`;
    }
    case "DatatypeConstraintComponent": {
      const dt = one(shapes, sourceShape, "datatype")?.value;
      return `${v} is not of type ${dt ? localName(dt) : "the required datatype"}`;
    }
    case "PatternConstraintComponent": {
      const pat = one(shapes, sourceShape, "pattern")?.value;
      return `${v} does not match the pattern ${pat ?? ""}`.trim();
    }
    case "ClassConstraintComponent": {
      const c = one(shapes, sourceShape, "class")?.value;
      return `${v} is not a ${c ? localName(c) : "member of the required class"}`;
    }
    default:
      return fallback || component;
  }
}

export async function checkConformance(
  config: VerifierConfig,
  type: CredentialTypeConfig,
  credential: Record<string, unknown>,
): Promise<ConformanceOutcome> {
  // 1. JSON-LD -> RDF with the locked loader.
  const refused: string[] = [];
  let nquads: string;
  try {
    nquads = (await jsonld.toRDF(credential as any, {
      format: "application/n-quads",
      documentLoader: makeLoader(config, refused) as any,
      safe: true,
    } as any)) as unknown as string;
  } catch (e) {
    if (refused.length) {
      throw new StageFailure(
        "CONTEXT_NOT_ALLOWED",
        `The credential uses a JSON-LD context this verifier does not have pinned: ${refused[0]}. Contexts are never fetched from the network.`,
        { refused, allowed: [...config.contexts.keys()] },
      );
    }
    const err = e as any;
    throw new StageFailure("JSONLD_EXPANSION_FAILED", `The credential is not valid JSON-LD under its contexts: ${err?.message ?? err}.`, {
      jsonldError: err?.name ?? null,
      details: err?.details ? JSON.parse(JSON.stringify(err.details, (_k, v) => (typeof v === "function" ? undefined : v))) : null,
    });
  }
  const data = new Store();
  data.addQuads(new Parser({ format: "N-Quads" }).parse(nquads));

  // 2. Locate the credential root: the node typed as both VerifiableCredential and the expected type.
  const typed = data
    .getSubjects(namedNode(`${RDF}type`), namedNode(type.typeIri), null)
    .filter((s) => data.has(quad(s as any, namedNode(`${RDF}type`), namedNode(VC_CREDENTIAL))));
  const roots = typed.filter((s) => data.getQuads(null, null, s, null).length === 0);
  if (roots.length === 0) {
    throw new StageFailure(
      "SHAPE_NOT_APPLIED",
      `No credential node of type ${type.typeIri} was found after JSON-LD expansion, so the shape cannot be applied. Check that \`type\` and \`@context\` define ${type.vcType} as ${type.typeIri}.`,
      { expectedType: type.typeIri, typesFound: [...new Set(data.getObjects(null, namedNode(`${RDF}type`), null).map((t) => t.value))] },
    );
  }
  if (roots.length > 1) {
    throw new StageFailure("SHAPE_NOT_APPLIED", `The document contains ${roots.length} credential roots of type ${type.typeIri}; expected exactly one.`);
  }
  let root: Term = roots[0];

  // 3. Skolemize a blank-node root so it can be named as sh:targetNode across graphs.
  if (root.termType === "BlankNode") {
    const iri = namedNode(ROOT_IRI);
    const rewritten: Quad[] = [];
    for (const q of data.getQuads(null, null, null, null)) {
      const s = q.subject.equals(root) ? iri : q.subject;
      const o = q.object.equals(root) ? iri : q.object;
      if (s !== q.subject || o !== q.object) {
        data.removeQuad(q);
        rewritten.push(quad(s as any, q.predicate, o as any, q.graph));
      }
    }
    data.addQuads(rewritten);
    root = iri;
  }

  // 4. Shapes graph: the configured shapes plus an explicit target on the root.
  const shapes = new Store(type.shapes.getQuads(null, null, null, null));
  shapes.addQuad(quad(namedNode(type.shape.shapeIri), namedNode(`${SH}targetNode`), root as any));

  // 5. Validate.
  const validator = new SHACLValidator(shapes as any);
  const report = await validator.validate(data as any);

  const paths = pathsFromRoot(data, root);
  const seen = new Set<string>();
  const violations: Violation[] = [];
  const collect = (results: any[]) => {
    for (const r of results) {
      const details: any[] = r.detail ?? [];
      if (details.length) {
        collect(details);
        continue;
      }
      const focus: Term = r.focusNode;
      const component = localName(r.sourceConstraintComponent?.value ?? "");
      const pathTerm: Term | null = r.path && r.path.termType ? r.path : null;
      const focusPath = paths.get(`${focus.termType}:${focus.value}`) ?? termText(focus);
      const leaf = pathTerm ? localName(pathTerm.value) : "";
      const full = [focusPath, leaf].filter(Boolean).join(".") || "(credential)";
      const valueText = r.value ? termText(r.value) : "";
      const raw = (r.message ?? []).map((m: Term) => m.value).join("; ");
      const msg = friendly(shapes, component, r.sourceShape, valueText, raw);
      const key = `${full}|${component}|${valueText}`;
      if (seen.has(key)) continue;
      seen.add(key);
      violations.push({
        path: full,
        message: `${full}: ${msg}`,
        ...(valueText ? { value: valueText } : {}),
        constraint: component,
        severity: localName(r.severity?.value ?? "Violation"),
        focusNode: termText(focus),
      });
    }
  };
  collect(report.results as any[]);

  const blocking = violations.filter((v) => v.severity === "Violation");
  if (!report.conforms && blocking.length > 0) {
    throw new StageFailure(
      "SHACL_VIOLATION",
      blocking.length === 1
        ? `The credential data breaks 1 rule of ${localName(type.shape.shapeIri)}: ${blocking[0].message}.`
        : `The credential data breaks ${blocking.length} rules of ${localName(type.shape.shapeIri)}: ${blocking.map((v) => v.message).join("; ")}.`,
      { shape: type.shape.shapeIri, violations },
    );
  }
  return { focusNode: termText(root), shape: type.shape.shapeIri, violations };
}
