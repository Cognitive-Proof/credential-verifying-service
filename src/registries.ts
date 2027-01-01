/**
 * Which TRQP registry governs a credential type at a given time: as the config names them, or as Utopia's signed Trusted
 * Registry List does (utopia-world, trust-list/README.md). The list says which registry to ask, never which issuers are good.
 */
import type { CredentialTypeConfig, RegistryConfig, VerifierConfig } from "./config.js";
import { ConfigError } from "./config.js";
import type { FetchLike } from "./stages/did.js";
import { signedListOptions } from "./trustlist/provider.js";
import { SignedList, type SignedListOptions } from "./trustlist/signed.js";

export interface RegistryDirectory {
  readonly description: string;
  /** Null when no registry governed the type then. Throws TrustListError when the list cannot be used. */
  find(type: CredentialTypeConfig, at: Date): Promise<RegistryConfig | null>;
  status(): Record<string, unknown>;
}

class ConfiguredRegistries implements RegistryDirectory {
  readonly description = "registries named in the config";
  constructor(private readonly registries: RegistryConfig[]) {}

  async find(type: CredentialTypeConfig): Promise<RegistryConfig | null> {
    return this.registries.find((r) => r.authority === type.authority) ?? null;
  }

  status() {
    return { provider: "config", registries: this.registries.length };
  }
}

interface Role {
  authority: string;
  endpoint: string;
  action: string;
  resource: string;
  since: number;
  /** The first moment it no longer holds. */
  until: number;
}

/** Strict: a list that can't be read in full isn't used in part. */
export function rolesFromList(doc: any): Role[] {
  const text = (v: unknown, what: string): string => {
    if (typeof v !== "string" || v === "") throw new Error(`${what} is missing`);
    return v;
  };
  const time = (v: unknown, what: string): number => {
    const t = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(String(v)) ? Date.parse(String(v)) : NaN;
    if (Number.isNaN(t)) throw new Error(`${what} ${JSON.stringify(v)} is not a UTC time`);
    return t;
  };
  if (!Array.isArray(doc.registries)) throw new Error("registries is missing");
  const roles: Role[] = [];
  doc.registries.forEach((r: any, i: number) => {
    const where = `registries[${i}]`;
    const authority = text(r?.authority, `${where}.authority`);
    const endpoint = text(r.endpoint, `${where}.endpoint`);
    if (!URL.canParse(endpoint) || new URL(endpoint).protocol !== "https:") throw new Error(`${where}.endpoint ${endpoint} is not an https URL`);
    if (!Array.isArray(r.recognizedFor)) throw new Error(`${where}.recognizedFor is missing`);
    for (const role of r.recognizedFor) {
      roles.push({
        authority,
        endpoint,
        action: text(role?.action, `${where} action`),
        resource: text(role.resource, `${where} resource`),
        since: time(role.since, `${where} since`),
        until: role.until === undefined ? Infinity : time(role.until, `${where} until`),
      });
    }
  });
  for (const [i, a] of roles.entries()) {
    const clash = roles.slice(i + 1).find((b) => a.action === b.action && a.resource === b.resource && a.since < b.until && b.since < a.until);
    if (clash) throw new Error(`${a.authority} and ${clash.authority} both answer for ${a.action} ${a.resource} at the same time`);
  }
  return roles;
}

export class ListedRegistries implements RegistryDirectory {
  readonly description: string;
  private readonly signed: SignedList<Role[]>;

  constructor(private readonly opts: SignedListOptions & { type: string; timeoutMs: number }) {
    this.description = `registry list ${opts.list} (${opts.source})`;
    this.signed = new SignedList(opts, (doc) => {
      if (doc?.type !== opts.type) throw new Error(`holds the wrong list: type ${JSON.stringify(doc?.type)}, expected "${opts.type}"`);
      return { sequence: doc.sequence, nextUpdate: doc.nextUpdate, value: () => rolesFromList(doc) };
    });
  }

  async find(type: CredentialTypeConfig, at: Date): Promise<RegistryConfig | null> {
    const t = at.getTime();
    const role = (await this.signed.value()).find(
      (r) => r.action === type.trqp.action && r.resource === type.trqp.resource && r.since <= t && t < r.until,
    );
    return role ? { authority: role.authority, endpoint: role.endpoint, timeoutMs: this.opts.timeoutMs } : null;
  }

  status() {
    return { provider: "list", ...this.signed.status(), roles: this.signed.current?.length ?? null };
  }
}

export function createRegistryDirectory(config: VerifierConfig, fetchImpl: FetchLike, now?: () => Date): RegistryDirectory {
  const { registries, registryList } = config.trqp;
  if (registries) return new ConfiguredRegistries(registries);
  if (!registryList) throw new ConfigError("trqp needs registries or registryList");
  return new ListedRegistries({
    ...signedListOptions(config, registryList, "trqp.registryList"),
    type: registryList.type,
    timeoutMs: registryList.timeoutMs,
    fetch: fetchImpl,
    now,
  });
}
