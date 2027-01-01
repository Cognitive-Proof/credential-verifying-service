/**
 * ETSI TS 119 602 trust list provider for the lists trust-list-c2pa publishes, e.g. CAWG-IDENTITY-TRUST-LIST.jws. Loading
 * and the nine consumer checks are in ./signed.ts; here is what the payload means. Anchors keep their full status history
 * (ServiceStatus + ServiceHistory), so trust can be evaluated at the credential's issuance time.
 */
import * as x509 from "@peculiar/x509";
import type { StatusChange, TrustAnchor, TrustListProvider, TrustListStatus } from "./provider.js";
import { SignedList, type SignedListOptions } from "./signed.js";

export interface EtsiProviderOptions extends SignedListOptions {
  /** Expected SchemeName (lang en), e.g. "CAWG Identity Trust List (DEV / TEST)". */
  schemeName: string;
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
  private readonly signed: SignedList<TrustAnchor[]>;

  constructor(opts: EtsiProviderOptions) {
    this.description = `ETSI trust list ${opts.list} (${opts.source})`;
    this.signed = new SignedList(opts, (doc) => {
      const info = doc?.LoTE?.ListAndSchemeInformation;
      const schemes = (info?.SchemeName ?? []).filter((n: any) => n?.lang === "en").map((n: any) => n.value);
      if (schemes.length !== 1 || schemes[0] !== opts.schemeName) {
        throw new Error(`holds the wrong list: SchemeName ${JSON.stringify(schemes)}, expected "${opts.schemeName}"`);
      }
      const sequence = info.LoTESequenceNumber;
      return { sequence, nextUpdate: info.NextUpdate, value: () => anchorsFromLote(doc.LoTE, `${opts.list} seq ${sequence}`) };
    });
  }

  status(): TrustListStatus {
    return { provider: "etsi", ...this.signed.status(), anchors: this.signed.current?.length ?? null };
  }

  anchors(): Promise<TrustAnchor[]> {
    return this.signed.value();
  }
}
