import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * The recorded internet, shared by the Node tests and the browser tests.
 * Given a URL, it returns what the real server sent on the day the fixtures
 * were recorded, or null. Nothing here touches the network.
 */

const fixtures = fileURLToPath(new URL("../../test/fixtures/", import.meta.url));
const hostile = `${fixtures}hostile/`;

export interface Recorded {
  status: number;
  body: string;
  contentType: string;
}

const read = (path: string): string | null => (existsSync(path) ? readFileSync(path, "utf8") : null);

const RDAP: Record<string, string> = {
  "https://rdap.verisign.com/com/v1/domain/example.com": "domain-example.com",
  "https://rdap.verisign.com/com/v1/domain/namecheap.com": "domain-namecheap.com.registry",
  "https://rdap.namecheap.com/domain/NAMECHEAP.COM": "domain-namecheap.com.registrar",
  "https://pubapi.registry.google/rdap/domain/pages.dev": "domain-pages.dev.registry",
  "https://rdap.cloudflare.com/rdap/v1/domain/pages.dev": "domain-pages.dev.registrar",
  "https://rdap.apnic.net/ip/1.1.1.1": "ip-1.1.1.1.apnic",
  "https://rdap.arin.net/registry/ip/8.8.8.8": "ip-8.8.8.8.arin",
  "https://rdap.arin.net/registry/ip/104.19.250.10": "ip-104.19.250.10.arin",
  "https://rdap.arin.net/registry/ip/104.20.23.154": "ip-104.20.23.154.arin",
  "https://rdap.arin.net/registry/ip/172.66.147.243": "ip-172.66.147.243.arin",
  "https://rdap.arin.net/registry/ip/2606:4700:10::6814:179a": "ip-2606-4700-10--6814-179a.arin",
  "https://rdap.arin.net/registry/ip/2606:4700:4700::1111": "ip-2606-4700-4700--1111.arin",
  "https://rdap.db.ripe.net/ip/193.0.6.139": "ip-193.0.6.139.ripe",
  "https://rdap.afrinic.net/rdap/ip/196.216.2.1": "ip-196.216.2.1.afrinic",
};

const DOH: Record<string, string> = { "cloudflare-dns.com": "cloudflare", "dns.google": "google" };

export function recorded(url: string): Recorded | null {
  const parsed = new URL(url);
  if (parsed.host === "data.iana.org") {
    const body = read(`${fixtures}bootstrap/${parsed.pathname.split("/").pop() ?? ""}`);
    return body === null ? null : { status: 200, body, contentType: "application/json" };
  }
  const resolver = DOH[parsed.host];
  if (resolver) {
    const body = read(`${fixtures}doh/${resolver}.${parsed.searchParams.get("name") ?? ""}.${parsed.searchParams.get("type") ?? ""}.json`);
    // A name nobody recorded does not exist, as far as these tests are concerned.
    return { status: 200, body: body ?? JSON.stringify({ Status: 3 }), contentType: "application/dns-json" };
  }
  const name = RDAP[decodeURI(url)];
  if (name) {
    const body = read(`${fixtures}${name}.json`);
    if (body !== null) return { status: 200, body, contentType: "application/rdap+json" };
  }
  return null;
}

/** A fetch that answers from the recordings, for the Node tests. Overrides win. */
export function recordedFetch(overrides: Record<string, Recorded | (() => never)> = {}): typeof fetch & { calls: string[] } {
  const calls: string[] = [];
  const impl = (input: RequestInfo | URL): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    calls.push(url);
    const override = overrides[url];
    if (typeof override === "function") return Promise.reject(new TypeError("Failed to fetch"));
    const answer = override ?? recorded(url) ?? { status: 404, body: JSON.stringify({ errorCode: 404, title: "Not Found" }), contentType: "application/rdap+json" };
    return Promise.resolve(new Response(answer.body, { status: answer.status, headers: { "content-type": answer.contentType } }));
  };
  return Object.assign(impl, { calls });
}

/** What the browser reports when CORS, DNS or the connection fails: nothing but a TypeError. */
export const unreadable = (): never => {
  throw new TypeError("Failed to fetch");
};

export function hostileRdap(name: string): Recorded {
  const body = read(`${hostile}${name}.json`);
  if (body === null) throw new Error(`no hostile fixture named ${name}`);
  return { status: 200, body, contentType: "application/rdap+json" };
}

export const NOW = Date.parse("2026-12-24T12:00:00Z");
