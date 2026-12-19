/**
 * ETSI TS 119 602 trust list provider for the lists trust-list-c2pa publishes as a compact JWS
 * (ES384, JAdES claimed signing time), e.g. CAWG-IDENTITY-TRUST-LIST.jws.
 *
 * Implements the nine consumer checks of trust-list-c2pa docs/CONSUMERS.md section 2:
 *   1. compact JWS, alg ES384 only
 *   2. claimed signing time: integer `iat`, or legacy `sigT` (RFC 3339, listed in crit); exactly one
 *   3. x5c[0] byte-identical to the pinned signer certificate, and x5t#S256 matches it
 *   4. pinned certificate valid at the signing time and now
 *   5. signature verifies with the pinned certificate's key
 *   6. SchemeName (lang en) is exactly the expected list name
 *   7. the JWS payload is the list (if `compareJson`, the published .json must be byte-identical)
 *   8. now is not past NextUpdate
 *   9. LoTESequenceNumber is not lower than the highest accepted (rollback protection)
 *
 * Anchors come from the verified payload only, with their full status history (ServiceStatus +
 * ServiceHistory), so trust can be evaluated at the credential's issuance time.
 *
 * Refresh: the verified list is reused for `refreshSeconds`. If a refresh fails, the last verified
 * list keeps being used until its NextUpdate, then the provider fails closed (CONSUMERS.md section 4).
 */
import { createHash, X509Certificate as NodeX509 } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { compactVerify, importX509 } from "jose";
import type { FetchLike } from "../stages/did.js";
import type { StatusChange, TrustAnchor, TrustListProvider, TrustListStatus } from "./provider.js";
import { TrustListError } from "./provider.js";

export interface EtsiProviderOptions {
  /** Base URL (https://…/v1/latest) or local directory holding <list>.jws (and <list>.json). */
  source: string;
  /** List basename, e.g. CAWG-IDENTITY-TRUST-LIST. */
  list: string;
  /** Expected SchemeName (lang en), e.g. "CAWG Identity Trust List (DEV / TEST)". */
  schemeName: string;
  /** PEM of the pinned list-signing certificate. */
  pinnedSignerPem: string;
  /** Lowest sequence number to accept (persist the highest accepted value between runs). */
  minSequence: number;
  /** Optional JSON file storing the highest accepted sequence number per list. */
  stateFile?: string;
  refreshSeconds: number;
  /** Also fetch <list>.json and require it to be byte-identical to the signed payload. */
  compareJson: boolean;
  fetch: FetchLike;
  now?: () => Date;
}

interface Loaded {
  anchors: TrustAnchor[];
  sequence: number;
  nextUpdate: Date;
  issued: string | null;
  signedAt: Date;
  loadedAt: Date;
}

const TRUSTED_SUFFIXES = ["/trusted", "/granted"];

/** Maps an ETSI / C2PA status URI to the short status the trust-list stage uses. */
export function shortStatus(uri: string): string {
  if (TRUSTED_SUFFIXES.some((s) => uri.endsWith(s))) return "trusted";
  if (uri.endsWith("/untrusted") || uri.endsWith("/withdrawn")) return "untrusted";
  return uri;
}

function enValue(list: unknown): string | null {
  if (!Array.isArray(list)) return null;
  const en = list.find((n: any) => n?.lang === "en") ?? list[0];
  return typeof en?.value === "string" ? en.value : null;
}

/** Turns an LoTE payload into trust anchors (oldest-first status history). */
export function anchorsFromLote(lote: any, sourceLabel: string): TrustAnchor[] {
  const out: TrustAnchor[] = [];
  for (const [ei, entity] of (lote?.TrustedEntitiesList ?? []).entries()) {
    const entityName = enValue(entity?.TrustedEntityInformation?.TEName) ?? `entity ${ei}`;
    for (const svc of entity?.TrustedEntityServices ?? []) {
      const info = svc?.ServiceInformation ?? {};
      const serviceName = enValue(info.ServiceName) ?? entityName;
      // ServiceHistory is newest first; the current status is in ServiceInformation.
      const history: StatusChange[] = [...(svc?.ServiceHistory ?? [])]
        .reverse()
        .map((h: any) => ({ status: shortStatus(String(h.ServiceStatus)), since: String(h.StatusStartingTime) }));
      history.push({ status: shortStatus(String(info.ServiceStatus)), since: String(info.StatusStartingTime) });
      for (const c of info.ServiceDigitalIdentity?.X509Certificates ?? []) {
        if (typeof c?.val !== "string") continue;
        let cert: x509.X509Certificate;
        try {
          cert = new x509.X509Certificate(Buffer.from(c.val, "base64"));
        } catch {
          continue; // An unparseable certificate can never be an anchor.
        }
        out.push({ name: entityName, source: `${sourceLabel}: ${serviceName}`, cert, statusHistory: history });
      }
    }
  }
  return out;
}

export class EtsiTrustListProvider implements TrustListProvider {
  readonly description: string;
  private loaded: Loaded | null = null;
  private lastError: TrustListError | null = null;
  private inflight: Promise<Loaded> | null = null;
  private highestSeq: number;
  private persistedSeq: number;
  private readonly pinned: NodeX509;
  private readonly now: () => Date;

  constructor(private readonly opts: EtsiProviderOptions) {
    this.description = `ETSI trust list ${opts.list} (${opts.source})`;
    this.pinned = new NodeX509(opts.pinnedSignerPem);
    this.now = opts.now ?? (() => new Date());
    this.persistedSeq = this.readState();
    this.highestSeq = Math.max(opts.minSequence, this.persistedSeq);
  }

  status(): TrustListStatus {
    return {
      provider: "etsi",
      list: this.opts.list,
      source: this.opts.source,
      sequence: this.loaded?.sequence ?? null,
      nextUpdate: this.loaded?.nextUpdate.toISOString() ?? null,
      loadedAt: this.loaded?.loadedAt.toISOString() ?? null,
      anchors: this.loaded?.anchors.length ?? null,
      lastError: this.lastError ? `${this.lastError.code}: ${this.lastError.message}` : null,
    };
  }

  async anchors(): Promise<TrustAnchor[]> {
    const now = this.now();
    const fresh = this.loaded && now.getTime() - this.loaded.loadedAt.getTime() < this.opts.refreshSeconds * 1000;
    if (this.loaded && fresh && now <= this.loaded.nextUpdate) return this.loaded.anchors;

    try {
      this.inflight ??= this.load().finally(() => (this.inflight = null));
      this.loaded = await this.inflight;
      this.lastError = null;
      return this.loaded.anchors;
    } catch (e) {
      const err = e instanceof TrustListError ? e : new TrustListError("TRUST_LIST_UNAVAILABLE", (e as Error).message);
      this.lastError = err;
      // Keep using the last verified list until its NextUpdate, then fail closed.
      if (this.loaded && now <= this.loaded.nextUpdate) return this.loaded.anchors;
      if (this.loaded) {
        throw new TrustListError(
          "TRUST_LIST_STALE",
          `The last verified ${this.opts.list} (sequence ${this.loaded.sequence}) passed its NextUpdate ${this.loaded.nextUpdate.toISOString()}, and refreshing failed: ${err.message}`,
          { refreshError: err.code, ...err.detail },
        );
      }
      throw err;
    }
  }

  private readState(): number {
    if (!this.opts.stateFile) return 0;
    try {
      const v = JSON.parse(readFileSync(this.opts.stateFile, "utf8"))?.[this.opts.list];
      return Number.isSafeInteger(v) ? v : 0;
    } catch {
      return 0;
    }
  }

  private writeState(seq: number): void {
    if (!this.opts.stateFile) return;
    let state: Record<string, unknown> = {};
    try {
      state = JSON.parse(readFileSync(this.opts.stateFile, "utf8"));
    } catch {
      /* new file */
    }
    state[this.opts.list] = seq;
    writeFileSync(this.opts.stateFile, JSON.stringify(state, null, 2) + "\n");
  }

  private async get(name: string): Promise<string> {
    const { source } = this.opts;
    if (!/^https?:\/\//.test(source)) {
      try {
        return readFileSync(join(source, name), "utf8");
      } catch (e) {
        throw new TrustListError("TRUST_LIST_UNAVAILABLE", `Cannot read ${join(source, name)}: ${(e as Error).message}`, { file: join(source, name) });
      }
    }
    const url = `${source.replace(/\/+$/, "")}/${name}`;
    let res;
    try {
      res = await this.opts.fetch(url);
    } catch (e) {
      throw new TrustListError("TRUST_LIST_UNAVAILABLE", `Cannot fetch ${url}: ${(e as any)?.cause?.code ?? (e as Error).message}`, { url });
    }
    if (!res.ok) throw new TrustListError("TRUST_LIST_UNAVAILABLE", `Fetching ${url} returned HTTP ${res.status}`, { url, httpStatus: res.status });
    return res.text();
  }

  private invalid(check: number, message: string, detail: Record<string, unknown> = {}): never {
    throw new TrustListError("TRUST_LIST_INVALID", `${this.opts.list} failed check ${check}: ${message}`, { check, list: this.opts.list, ...detail });
  }

  private async load(): Promise<Loaded> {
    const now = this.now();
    const pinnedDer = this.pinned.raw;
    const notBefore = new Date(this.pinned.validFrom);
    const notAfter = new Date(this.pinned.validTo);
    const within = (t: Date) => t >= notBefore && t <= notAfter;

    if (!within(now)) this.invalid(4, `the pinned signer certificate is not valid now (valid ${notBefore.toISOString()} to ${notAfter.toISOString()})`);

    const jws = (await this.get(`${this.opts.list}.jws`)).trim();
    if (jws.split(".").length !== 3) this.invalid(1, "not a compact JWS");

    // 1 + 5: ES384 only, signature with the pinned key. sigT is allowed in crit; its meaning is checked below.
    let verified;
    try {
      const key = await importX509(this.opts.pinnedSignerPem, "ES384");
      verified = await compactVerify(jws, key, { algorithms: ["ES384"], crit: { sigT: true } });
    } catch (e) {
      const code = (e as any)?.code ?? (e as Error).name;
      if (code === "ERR_JOSE_ALG_NOT_ALLOWED") this.invalid(1, "the JWS alg is not ES384");
      this.invalid(5, `the signature does not verify with the pinned signer certificate (${code})`);
    }
    const h = verified.protectedHeader as Record<string, any>;

    // 3: x5c / x5t#S256 must be the pinned certificate (trust comes from the pin, not the header).
    if (!Array.isArray(h.x5c) || !Buffer.from(String(h.x5c[0] ?? ""), "base64").equals(pinnedDer)) {
      this.invalid(3, "x5c[0] is not the pinned signer certificate");
    }
    if (h["x5t#S256"] !== createHash("sha256").update(pinnedDer).digest("base64url")) this.invalid(3, "x5t#S256 does not match the pinned signer certificate");

    // 2: claimed signing time.
    let signedAt: Date;
    if (("iat" in h) === ("sigT" in h)) this.invalid(2, "exactly one of iat or sigT must be present");
    if ("iat" in h) {
      if (!Number.isSafeInteger(h.iat)) this.invalid(2, `iat must be an integer, got ${JSON.stringify(h.iat)}`);
      signedAt = new Date(h.iat * 1000);
    } else {
      if (!Array.isArray(h.crit) || !h.crit.includes("sigT")) this.invalid(2, "legacy sigT must be listed in crit");
      if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(String(h.sigT))) this.invalid(2, `bad sigT ${JSON.stringify(h.sigT)}`);
      signedAt = new Date(h.sigT);
    }
    if (Array.isArray(h.crit) && h.crit.some((c: string) => c !== "sigT")) this.invalid(2, `unexpected crit entries ${JSON.stringify(h.crit)}`);

    // 4: pinned certificate valid at the signing time.
    if (!within(signedAt!)) this.invalid(4, `signing time ${signedAt!.toISOString()} is outside the signer certificate's validity`);

    // 6: the payload is the list we asked for.
    const payloadText = new TextDecoder().decode(verified.payload);
    let doc: any;
    try {
      doc = JSON.parse(payloadText);
    } catch {
      this.invalid(6, "the signed payload is not JSON");
    }
    const info = doc?.LoTE?.ListAndSchemeInformation;
    const schemes = (info?.SchemeName ?? []).filter((n: any) => n?.lang === "en").map((n: any) => n.value);
    if (schemes.length !== 1 || schemes[0] !== this.opts.schemeName) {
      this.invalid(6, `holds the wrong list: SchemeName ${JSON.stringify(schemes)}, expected "${this.opts.schemeName}"`);
    }

    // 7: the published .json, if compared, must be the signed payload.
    if (this.opts.compareJson) {
      const json = await this.get(`${this.opts.list}.json`);
      if (json !== payloadText) this.invalid(7, `${this.opts.list}.json differs from the signed payload`);
    }

    // 8: freshness.
    const nextUpdate = new Date(info.NextUpdate);
    if (Number.isNaN(nextUpdate.getTime())) this.invalid(8, `NextUpdate ${JSON.stringify(info.NextUpdate)} is not a date`);
    if (nextUpdate < now) {
      throw new TrustListError("TRUST_LIST_STALE", `${this.opts.list} is stale: NextUpdate ${info.NextUpdate} has passed.`, {
        check: 8,
        sequence: info.LoTESequenceNumber,
        nextUpdate: info.NextUpdate,
      });
    }

    // 9: rollback.
    const seq = info.LoTESequenceNumber;
    if (!Number.isSafeInteger(seq)) this.invalid(9, `LoTESequenceNumber ${JSON.stringify(seq)} is not an integer`);
    if (seq < this.highestSeq) this.invalid(9, `sequence ${seq} is older than the highest accepted ${this.highestSeq} (rollback?)`, { sequence: seq, highestAccepted: this.highestSeq });
    this.highestSeq = seq;
    if (seq !== this.persistedSeq) {
      this.writeState(seq);
      this.persistedSeq = seq;
    }

    return {
      anchors: anchorsFromLote(doc.LoTE, `${this.opts.list} seq ${seq}`),
      sequence: seq,
      nextUpdate,
      issued: info.ListIssueDateTime ?? null,
      signedAt: signedAt!,
      loadedAt: now,
    };
  }
}
