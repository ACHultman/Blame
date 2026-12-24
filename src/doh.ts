import type { Dns, MxRecord } from "./dns.js";
import { DnsError } from "./errors.js";
import type { FetchLike } from "./http.js";
import { parseIp } from "./ip.js";

/**
 * DNS over HTTPS, using the JSON form that public resolvers offer next to the
 * binary one. A browser cannot open a UDP socket, so this is the only DNS a
 * web page gets. It has no Node dependencies and works in both places.
 *
 * Whoever runs the resolver sees every name asked for. That is why the
 * resolver is a named choice here and never a default buried in a URL.
 */
export interface DohResolver {
  id: string;
  /** What to call it in front of a person. */
  label: string;
  operator: string;
  /** The only host this resolver's queries go to. */
  host: string;
  endpoint: string;
  privacyPolicy: string;
}

/**
 * Resolvers that answered the JSON form with `Access-Control-Allow-Origin: *`
 * when I tested them on 2026-12-24. Quad9, NextDNS, AdGuard and Mullvad did
 * not: no JSON endpoint reachable, or no CORS header on it.
 */
export const DOH_RESOLVERS: readonly DohResolver[] = [
  {
    id: "cloudflare",
    label: "Cloudflare",
    operator: "Cloudflare, Inc.",
    host: "cloudflare-dns.com",
    endpoint: "https://cloudflare-dns.com/dns-query",
    privacyPolicy: "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
  },
  {
    id: "google",
    label: "Google",
    operator: "Google LLC",
    host: "dns.google",
    endpoint: "https://dns.google/resolve",
    privacyPolicy: "https://developers.google.com/speed/public-dns/privacy",
  },
];

const TYPE = { A: 1, AAAA: 28, MX: 15, TXT: 16 } as const;
type RecordType = keyof typeof TYPE;

// RFC 1035 response codes, by the names resolvers use for them.
const RCODE: Record<number, string> = { 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED" };

const MAX_BODY = 64 * 1024;
const MAX_ANSWERS = 64;
const CACHE_MS = 5 * 60 * 1000;
const HOSTNAME = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/i;

export interface DohOptions {
  fetch?: FetchLike;
  now?: () => number;
  timeoutMs?: number;
  /** Called with each URL just before it is requested. */
  onRequest?: (url: string) => void;
}

/** TXT data arrives as one or more quoted strings, or bare, depending on the resolver. */
function unquoteTxt(data: string): string {
  const trimmed = data.trim();
  if (!trimmed.startsWith('"')) return trimmed;
  let out = "";
  let inside = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "\\" && inside && i + 1 < trimmed.length) {
      out += trimmed[++i] ?? "";
    } else if (ch === '"') {
      inside = !inside;
    } else if (inside) {
      out += ch ?? "";
    }
  }
  return out;
}

/**
 * A `Dns` that asks one DoH resolver. Answers are cached for five minutes, so
 * a lookup followed by a report draft asks each question once.
 */
export function dohDns(resolver: DohResolver, options: DohOptions = {}): Dns {
  const fetchImpl: FetchLike = options.fetch ?? ((url, init) => fetch(url, init));
  const now = options.now ?? Date.now;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const cache = new Map<string, { expires: number; answers: Promise<string[]> }>();

  const fail = (code: string, cause?: unknown): DnsError =>
    new DnsError(code, { message: `DNS lookup through ${resolver.host} failed (${code}).`, ...(cause === undefined ? {} : { cause }) });

  async function ask(name: string, type: RecordType): Promise<string[]> {
    const host = name.replace(/\.$/, "");
    if (host.length > 253 || !HOSTNAME.test(host)) throw fail("EBADNAME");
    const url = `${resolver.endpoint}?name=${encodeURIComponent(host)}&type=${type}`;
    options.onRequest?.(url);

    let text: string;
    let status: number;
    try {
      const response = await fetchImpl(url, {
        headers: { accept: "application/dns-json" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      status = response.status;
      text = await response.text();
    } catch (err) {
      const name = err instanceof Error ? err.name : "";
      throw fail(name === "TimeoutError" || name === "AbortError" ? "ETIMEOUT" : "ECONNREFUSED", err);
    }
    if (status === 429) throw fail("ERATELIMIT");
    if (status < 200 || status > 299) throw fail(`HTTP${status}`);
    if (text.length > MAX_BODY) throw fail("ETOOBIG");

    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      throw fail("EBADRESP");
    }
    if (typeof body !== "object" || body === null) throw fail("EBADRESP");
    const { Status: rcode, Answer: answer } = body as { Status?: unknown; Answer?: unknown };
    if (typeof rcode !== "number") throw fail("EBADRESP");
    // "No such name" is an answer, the same as in dns.ts.
    if (rcode === 3) return [];
    if (rcode !== 0) throw fail(RCODE[rcode] ?? `RCODE${rcode}`);
    if (!Array.isArray(answer)) return [];

    const out: string[] = [];
    for (const record of answer.slice(0, MAX_ANSWERS) as unknown[]) {
      if (typeof record !== "object" || record === null) continue;
      const { type: recordType, data } = record as { type?: unknown; data?: unknown };
      // CNAMEs come back in the same list. Only the type that was asked for counts.
      if (recordType !== TYPE[type] || typeof data !== "string" || data.length > 2_048) continue;
      out.push(data);
    }
    return out;
  }

  function cached(name: string, type: RecordType): Promise<string[]> {
    const key = `${type} ${name.toLowerCase()}`;
    const hit = cache.get(key);
    if (hit && hit.expires > now()) return hit.answers;
    const answers = ask(name, type);
    cache.set(key, { expires: now() + CACHE_MS, answers });
    // A failure is not worth remembering.
    answers.catch(() => cache.delete(key));
    return answers;
  }

  return {
    resolve4: async (host) => (await cached(host, "A")).filter((a) => parseIp(a)?.version === 4),
    resolve6: async (host) => (await cached(host, "AAAA")).filter((a) => parseIp(a)?.version === 6),
    resolveMx: async (host) =>
      (await cached(host, "MX"))
        .map((data): MxRecord | null => {
          const [priority = "", exchange = ""] = data.trim().split(/\s+/);
          const name = exchange.replace(/\.$/, "");
          // "0 ." is a null MX: keep it, with the empty exchange dns.ts would give.
          if (!/^\d{1,5}$/.test(priority) || (name !== "" && !HOSTNAME.test(name))) return null;
          return { exchange: name, priority: Number(priority) };
        })
        .filter((r): r is MxRecord => r !== null),
    resolveTxt: async (host) => (await cached(host, "TXT")).map(unquoteTxt),
  };
}

/** For "DNS: off". Every question fails with a sentence that says why. */
export function noDns(): Dns {
  const off = (): Promise<never> =>
    Promise.reject(new DnsError("EDNSOFF", { message: "DNS lookups are turned off, so this step was skipped." }));
  return { resolve4: off, resolve6: off, resolveMx: off, resolveTxt: off };
}
