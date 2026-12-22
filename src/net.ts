/** Bounded HTTPS GET for documents named by a credential: one timeout for the whole exchange, a size cap, no redirects. */
import type { FetchLike } from "./stages/did.js";

export class FetchProblem extends Error {
  constructor(
    readonly reason: "unreachable" | "timeout" | "too-large" | "http-status",
    message: string,
  ) {
    super(message);
  }
}

export async function fetchLimited(
  fetchImpl: FetchLike,
  url: string,
  opts: { timeoutMs: number; maxBytes: number; accept: string },
): Promise<string> {
  const ac = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  // Raced as well as aborted, so a fetch or body that ignores the signal still can't hold the request open.
  const timeout = new Promise<never>((_ok, reject) => {
    timer = setTimeout(() => {
      reject(new FetchProblem("timeout", `no complete answer within ${opts.timeoutMs} ms`));
      ac.abort();
    }, opts.timeoutMs);
  });
  const get = async (): Promise<string> => {
    // A redirect could leave the issuer's host, so it is an error, not followed.
    const res = await fetchImpl(url, { signal: ac.signal, headers: { accept: opts.accept }, redirect: "error" });
    if (!res.ok) throw new FetchProblem("http-status", `HTTP ${res.status}`);
    if (!res.body) return "";
    // The stream is after any Content-Encoding is undone, so this caps the decoded size.
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
      size += chunk.byteLength;
      if (size > opts.maxBytes) throw new FetchProblem("too-large", `the response is larger than ${opts.maxBytes} bytes`);
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
  };
  try {
    return await Promise.race([get(), timeout]);
  } catch (e) {
    if (e instanceof FetchProblem) throw e;
    const err = e as any;
    throw new FetchProblem("unreachable", String(err?.cause?.code ?? err?.cause?.message ?? err?.message ?? err));
  } finally {
    clearTimeout(timer);
    ac.abort();
  }
}
