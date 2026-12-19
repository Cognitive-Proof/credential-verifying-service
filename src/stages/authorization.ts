/**
 * Stage 2: was the issuer authorized by the governing authority to issue this credential type
 * at the issuance time? Asks the TRQP registry configured for the authority (never an endpoint
 * the credential supplies) with a point-in-time query: POST {endpoint}/authorization.
 */
import type { CredentialTypeConfig, VerifierConfig } from "../config.js";
import { StageFailure } from "../report.js";

export type HttpPost = (url: string, body: unknown, timeoutMs: number) => Promise<{ status: number; json: unknown }>;

export const defaultHttpPost: HttpPost = async (url, body, timeoutMs) => {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body),
      signal: ac.signal,
    });
    const text = await res.text();
    let json: unknown = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { _unparsed: text.slice(0, 500) };
    }
    return { status: res.status, json };
  } finally {
    clearTimeout(timer);
  }
};

export interface AuthorizationOutcome {
  registry: string;
  query: Record<string, unknown>;
  response: Record<string, unknown>;
}

const REASONS: Record<string, string> = {
  no_matching_policy: "the registry has no grant for this issuer, action and credential type",
  revoked: "the issuer's grant had been revoked by that time",
  expired: "the issuer's grant had expired by that time",
  not_yet_granted: "the issuer's grant did not start until after that time",
  invalid_context_time: "the registry could not parse the requested time",
};

export async function checkAuthorization(
  config: VerifierConfig,
  type: CredentialTypeConfig,
  issuer: string,
  time: string,
  post: HttpPost,
): Promise<AuthorizationOutcome> {
  const registry = config.trqp.registries.find((r) => r.authority === type.authority);
  if (!registry) {
    // loadConfig already guarantees this; kept as a defensive check.
    throw new StageFailure("NO_REGISTRY_FOR_AUTHORITY", `No TRQP registry is configured for authority ${type.authority}.`, {
      authority: type.authority,
    });
  }
  const url = `${registry.endpoint.replace(/\/+$/, "")}/authorization`;
  const query = {
    entity_id: issuer,
    authority_id: type.authority,
    action: type.trqp.action,
    resource: type.trqp.resource,
    context: { time },
  };

  let res;
  try {
    res = await post(url, query, registry.timeoutMs);
  } catch (e) {
    const err = e as Error;
    const timedOut = err.name === "AbortError" || err.name === "TimeoutError";
    throw new StageFailure(
      "TRQP_UNREACHABLE",
      timedOut
        ? `The TRQP registry ${url} did not answer within ${registry.timeoutMs} ms. Authorization is unknown, not denied.`
        : `The TRQP registry ${url} could not be reached (${(err as any).cause?.code ?? err.message}). Authorization is unknown, not denied.`,
      { registry: url, query },
      "indeterminate",
    );
  }

  const body = (res.json && typeof res.json === "object" ? res.json : {}) as Record<string, unknown>;
  if (res.status !== 200) {
    throw new StageFailure(
      "TRQP_BAD_RESPONSE",
      `The TRQP registry ${url} answered HTTP ${res.status}${body.detail ? `: ${String(body.detail)}` : ""}. Authorization is unknown.` +
        (Object.keys(body).length === 0 ? " The response had no JSON body; check that this endpoint is a TRQP registry." : ""),
      { registry: url, httpStatus: res.status, response: body, query },
      "indeterminate",
    );
  }
  if (typeof body.authorized !== "boolean") {
    throw new StageFailure("TRQP_BAD_RESPONSE", `The TRQP registry ${url} returned a response without a boolean "authorized".`, {
      registry: url,
      response: body,
      query,
    }, "indeterminate");
  }
  if (!body.authorized) {
    const reason = typeof body.reason === "string" ? body.reason : "unspecified";
    throw new StageFailure(
      "ISSUER_NOT_AUTHORIZED",
      `${issuer} was not authorized by ${type.authority} to ${type.trqp.action} ${type.name} (${type.id}) at ${time}: ${REASONS[reason] ?? `registry reason "${reason}"`}.`,
      {
        reason,
        queriedTime: time,
        registry: url,
        evidence: body.evidence ?? [],
        ...(body.policy_epoch ? { policyEpoch: body.policy_epoch } : {}),
      },
    );
  }
  return { registry: url, query, response: body };
}
