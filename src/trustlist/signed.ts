/**
 * A list signed by a pinned signer and published as a compact JWS (ES384, JAdES claimed signing time): loads it, checks it
 * and keeps it. One key signs several lists, in more than one format, so what the payload holds is for `read` to say.
 *
 * The checks, numbered as in trust-list-c2pa docs/CONSUMERS.md section 2:
 *   1. compact JWS, alg ES384 only
 *   2. claimed signing time: integer `iat`, or legacy `sigT` (RFC 3339, listed in crit); exactly one
 *   3. x5c[0] byte-identical to the pinned signer certificate, and x5t#S256 matches it
 *   4. pinned certificate valid at the signing time and now
 *   5. signature verifies with the pinned certificate's key
 *   6. it is the list that was asked for (`read`)
 *   7. the JWS payload is the list (if `compareJson`, the published .json must be byte-identical)
 *   8. now is not past its next update
 *   9. its sequence number is not lower than the highest accepted (rollback protection)
 *
 * Refresh: the verified list is reused for `refreshSeconds`. If a refresh fails, the last verified list keeps being used
 * until its next update, then this fails closed (CONSUMERS.md section 4).
 */
import { createHash, X509Certificate as NodeX509 } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { compactVerify, importX509 } from "jose";
import type { FetchLike } from "../stages/did.js";

/** The list itself could not be used (not the signer's or issuer's fault): reported as indeterminate. */
export class TrustListError extends Error {
  constructor(
    readonly code: "TRUST_LIST_UNAVAILABLE" | "TRUST_LIST_INVALID" | "TRUST_LIST_STALE",
    message: string,
    readonly detail: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

export interface SignedListOptions {
  /** Base URL (https://…/v1/latest) or local directory holding <list>.jws (and <list>.json). */
  source: string;
  /** List basename, e.g. CAWG-IDENTITY-TRUST-LIST. */
  list: string;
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

/** What `read` finds in a verified payload. `value` is made only once the other checks have passed. */
export interface ListContents<T> {
  sequence: unknown;
  nextUpdate: unknown;
  value: () => T;
}

interface Loaded<T> {
  value: T;
  sequence: number;
  nextUpdate: Date;
  loadedAt: Date;
}

const FETCH_TIMEOUT_MS = 5000;
/** After a failed refresh, how long the list already held is used before asking again. */
const RETRY_MS = 30_000;

export class SignedList<T> {
  private loaded: Loaded<T> | null = null;
  private retryAt = 0;
  private lastError: TrustListError | null = null;
  private inflight: Promise<Loaded<T>> | null = null;
  private highestSeq: number;
  private persistedSeq: number;
  private readonly pinned: NodeX509;
  private readonly now: () => Date;

  /** `read` throws, with a reason, if the payload isn't the expected list (check 6). */
  constructor(
    private readonly opts: SignedListOptions,
    private readonly read: (doc: any) => ListContents<T>,
  ) {
    this.pinned = new NodeX509(opts.pinnedSignerPem);
    this.now = opts.now ?? (() => new Date());
    this.persistedSeq = this.readState();
    this.highestSeq = Math.max(opts.minSequence, this.persistedSeq);
  }

  /** The list now held, if any. */
  get current(): T | null {
    return this.loaded?.value ?? null;
  }

  status() {
    return {
      list: this.opts.list,
      source: this.opts.source,
      sequence: this.loaded?.sequence ?? null,
      nextUpdate: this.loaded?.nextUpdate.toISOString() ?? null,
      loadedAt: this.loaded?.loadedAt.toISOString() ?? null,
      lastError: this.lastError ? `${this.lastError.code}: ${this.lastError.message}` : null,
    };
  }

  /** Throws TrustListError when the list cannot be loaded or fails a check. */
  async value(): Promise<T> {
    const now = this.now();
    const fresh = this.loaded && (now.getTime() - this.loaded.loadedAt.getTime() < this.opts.refreshSeconds * 1000 || now.getTime() < this.retryAt);
    if (this.loaded && fresh && now <= this.loaded.nextUpdate) return this.loaded.value;

    try {
      this.inflight ??= this.load().finally(() => (this.inflight = null));
      this.loaded = await this.inflight;
      this.lastError = null;
      return this.loaded.value;
    } catch (e) {
      const err = e instanceof TrustListError ? e : new TrustListError("TRUST_LIST_UNAVAILABLE", (e as Error).message);
      this.lastError = err;
      this.retryAt = now.getTime() + RETRY_MS;
      // Keep using the last verified list until its NextUpdate, then fail closed.
      if (this.loaded && now <= this.loaded.nextUpdate) return this.loaded.value;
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
    // The whole exchange is timed, and raced, so a list host that hangs can't hold a verification open.
    const signal = AbortSignal.timeout(FETCH_TIMEOUT_MS);
    const timeout = new Promise<never>((_ok, reject) => signal.addEventListener("abort", () => reject(new Error(`no complete answer within ${FETCH_TIMEOUT_MS} ms`)), { once: true }));
    const ask = async () => {
      const res = await this.opts.fetch(url, { signal });
      return { ok: res.ok, status: res.status, text: res.ok ? await res.text() : "" };
    };
    let res;
    try {
      res = await Promise.race([ask(), timeout]);
    } catch (e) {
      throw new TrustListError("TRUST_LIST_UNAVAILABLE", `Cannot fetch ${url}: ${(e as any)?.cause?.code ?? (e as Error).message}`, { url });
    }
    if (!res.ok) throw new TrustListError("TRUST_LIST_UNAVAILABLE", `Fetching ${url} returned HTTP ${res.status}`, { url, httpStatus: res.status });
    return res.text;
  }

  private invalid(check: number, message: string, detail: Record<string, unknown> = {}): never {
    throw new TrustListError("TRUST_LIST_INVALID", `${this.opts.list} failed check ${check}: ${message}`, { check, list: this.opts.list, ...detail });
  }

  private async load(): Promise<Loaded<T>> {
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
    let contents!: ListContents<T>;
    try {
      contents = this.read(doc);
    } catch (e) {
      this.invalid(6, (e as Error).message);
    }

    // 7: the published .json, if compared, must be the signed payload.
    if (this.opts.compareJson) {
      const json = await this.get(`${this.opts.list}.json`);
      if (json !== payloadText) this.invalid(7, `${this.opts.list}.json differs from the signed payload`);
    }

    // 8: freshness.
    const nextUpdate = new Date(typeof contents.nextUpdate === "string" ? contents.nextUpdate : NaN);
    if (Number.isNaN(nextUpdate.getTime())) this.invalid(8, `its next update ${JSON.stringify(contents.nextUpdate)} is not a date`);
    if (nextUpdate < now) {
      throw new TrustListError("TRUST_LIST_STALE", `${this.opts.list} is stale: NextUpdate ${contents.nextUpdate} has passed.`, {
        check: 8,
        sequence: contents.sequence,
        nextUpdate: contents.nextUpdate,
      });
    }

    // 9: rollback.
    const seq = contents.sequence as number;
    if (!Number.isSafeInteger(seq)) this.invalid(9, `sequence number ${JSON.stringify(seq)} is not an integer`);
    if (seq < this.highestSeq) this.invalid(9, `sequence ${seq} is older than the highest accepted ${this.highestSeq} (rollback?)`, { sequence: seq, highestAccepted: this.highestSeq });
    let value!: T;
    try {
      value = contents.value();
    } catch (e) {
      this.invalid(6, (e as Error).message);
    }
    this.highestSeq = seq;
    if (seq !== this.persistedSeq) {
      this.writeState(seq);
      this.persistedSeq = seq;
    }
    return { value, sequence: seq, nextUpdate, loadedAt: now };
  }
}
