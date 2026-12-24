import { LookupError } from "../errors.js";
import type { HttpClient } from "../http.js";
import { cidrContains, parseCidr, type Cidr, type ParsedIp } from "../ip.js";

const IANA = "https://data.iana.org/rdap";
const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;

/** rdap.org is a redirector that does the bootstrap lookup server-side. */
export const FALLBACK_BASE = "https://rdap.org/";

export type Registry = "dns" | "ipv4" | "ipv6";

export type ServiceMatch =
  /** Base URL of the authoritative RDAP server, with a trailing slash. */
  | { base: string; via: "iana-bootstrap" }
  /** IANA could not be reached, so let rdap.org work it out. */
  | { base: string; via: "rdap.org-fallback" }
  /** IANA answered, and lists no HTTPS RDAP server for this. Asking rdap.org would only 404. */
  | { base: null; via: "iana-bootstrap" };

function resolve(services: Service[] | null, base: string | undefined): ServiceMatch {
  if (base) return { base, via: "iana-bootstrap" };
  if (services === null) return { base: FALLBACK_BASE, via: "rdap.org-fallback" };
  return { base: null, via: "iana-bootstrap" };
}

type Service = [entries: string[], urls: string[]];

function isServiceList(value: unknown): value is Service[] {
  return (
    Array.isArray(value) &&
    value.every(
      (s) =>
        Array.isArray(s) &&
        s.length >= 2 &&
        Array.isArray(s[0]) &&
        Array.isArray(s[1]) &&
        s[0].every((e) => typeof e === "string") &&
        s[1].every((u) => typeof u === "string"),
    )
  );
}

/** Registries list both http and https for the same server. Only https will do. */
function pickHttps(urls: string[]): string | null {
  const https = urls.find((u) => u.startsWith("https://"));
  if (!https) return null;
  return https.endsWith("/") ? https : `${https}/`;
}

/**
 * RFC 9224 bootstrap: IANA publishes four small JSON files that map TLDs, IP
 * prefixes and AS number ranges to the RDAP server that is authoritative for
 * them. Fetch each at most once a day and answer from memory after that.
 *
 * If IANA cannot be reached, the answer is rdap.org, a public redirector that
 * performs the same lookup on its side.
 */
export class Bootstrap {
  constructor(private readonly http: HttpClient) {}

  private async services(registry: Registry, signal?: AbortSignal): Promise<Service[] | null> {
    try {
      const { body } = await this.http.getJson(`${IANA}/${registry}.json`, {
        ttlMs: BOOTSTRAP_TTL_MS,
        ...(signal ? { signal } : {}),
      });
      const services = (body as { services?: unknown }).services;
      return isServiceList(services) ? services : null;
    } catch (err) {
      if (err instanceof LookupError) return null;
      throw err;
    }
  }

  /** Longest matching suffix wins: an entry for "co.uk" would beat "uk". */
  async forDomain(domain: string, signal?: AbortSignal): Promise<ServiceMatch> {
    const services = await this.services("dns", signal);
    let best: { labels: number; base: string } | null = null;
    for (const [entries, urls] of services ?? []) {
      const base = pickHttps(urls);
      if (!base) continue;
      for (const entry of entries) {
        const suffix = entry.toLowerCase();
        if (domain !== suffix && !domain.endsWith(`.${suffix}`)) continue;
        const labels = suffix.split(".").length;
        if (!best || labels > best.labels) best = { labels, base };
      }
    }
    return resolve(services, best?.base);
  }

  /** Longest matching prefix wins. */
  async forIp(ip: ParsedIp, signal?: AbortSignal): Promise<ServiceMatch> {
    const services = await this.services(ip.version === 4 ? "ipv4" : "ipv6", signal);
    let best: { cidr: Cidr; base: string } | null = null;
    for (const [entries, urls] of services ?? []) {
      const base = pickHttps(urls);
      if (!base) continue;
      for (const entry of entries) {
        const cidr = parseCidr(entry);
        if (!cidr || !cidrContains(cidr, ip)) continue;
        if (!best || cidr.length > best.cidr.length) best = { cidr, base };
      }
    }
    return resolve(services, best?.base);
  }
}
