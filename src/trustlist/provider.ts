/**
 * Trust list providers. A provider returns the trust anchors (root/issuing CA certificates)
 * with their status history, so trust can be evaluated at the credential's issuance time.
 *
 * MockTrustListProvider reads the same entry format as trust-list-c2pa (entries/<list>/*.yaml
 * plus PEM files), so entries can be copied straight from that repo. An ETSI TS 119 602 / JWS
 * provider against the published trust-list-c2pa lists is planned behind the same interface.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { webcrypto } from "node:crypto";
import * as x509 from "@peculiar/x509";
import YAML from "yaml";
import { ConfigError, resolvePath, type VerifierConfig } from "../config.js";

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

export interface StatusChange {
  status: string;
  since: string;
}

export interface TrustAnchor {
  /** Entity name from the trust list entry. */
  name: string;
  /** Where the anchor came from (entry file + cert path). */
  source: string;
  cert: x509.X509Certificate;
  /** Oldest first; the last entry is the current status. */
  statusHistory: StatusChange[];
}

export interface TrustListProvider {
  readonly description: string;
  anchors(): Promise<TrustAnchor[]>;
}

export class MockTrustListProvider implements TrustListProvider {
  readonly description: string;
  private readonly list: TrustAnchor[];

  constructor(entriesDir: string, baseDir: string) {
    this.description = `mock trust list (${entriesDir})`;
    this.list = [];
    let files: string[];
    try {
      files = readdirSync(entriesDir).filter((f) => f.endsWith(".yaml") || f.endsWith(".yml"));
    } catch (e) {
      throw new ConfigError(`trustList.mock.entries: cannot read ${entriesDir}: ${(e as Error).message}`);
    }
    for (const f of files.sort()) {
      const path = join(entriesDir, f);
      let entry: any;
      try {
        entry = YAML.parse(readFileSync(path, "utf8"));
      } catch (e) {
        throw new ConfigError(`trust list entry ${path}: ${(e as Error).message}`);
      }
      if (!entry?.name || !Array.isArray(entry.services)) {
        throw new ConfigError(`trust list entry ${path}: needs "name" and a "services" list`);
      }
      for (const [i, svc] of entry.services.entries()) {
        if (typeof svc?.cert !== "string") throw new ConfigError(`trust list entry ${path}: services[${i}].cert is missing`);
        const certPath = resolve(baseDir, svc.cert);
        let cert: x509.X509Certificate;
        try {
          cert = new x509.X509Certificate(readFileSync(certPath, "utf8"));
        } catch (e) {
          throw new ConfigError(`trust list entry ${path}: cannot load ${certPath}: ${(e as Error).message}`);
        }
        const history: StatusChange[] = Array.isArray(svc.status_history) && svc.status_history.length
          ? svc.status_history.map((h: any) => ({ status: String(h.status), since: String(h.since) }))
          : [{ status: "trusted", since: "1970-01-01T00:00:00Z" }];
        this.list.push({ name: String(entry.name), source: `${f} -> ${svc.cert}`, cert, statusHistory: history });
      }
    }
  }

  async anchors(): Promise<TrustAnchor[]> {
    return this.list;
  }
}

export function createTrustListProvider(config: VerifierConfig): TrustListProvider {
  if (config.trustList.mode === "mock" && config.trustList.mock) {
    return new MockTrustListProvider(resolvePath(config, config.trustList.mock.entries), resolvePath(config, config.trustList.mock.baseDir));
  }
  throw new ConfigError(`trustList.mode "${config.trustList.mode}" is not supported in this version`);
}

/** Status of an anchor at time t: the last history entry whose `since` is <= t. */
export function statusAt(anchor: TrustAnchor, t: Date): StatusChange | null {
  let current: StatusChange | null = null;
  for (const h of anchor.statusHistory) {
    if (Date.parse(h.since) <= t.getTime()) current = h;
  }
  return current;
}
