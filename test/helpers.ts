import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Deps } from "../src/blame.js";
import type { Dns, MxRecord } from "../src/dns.js";
import { HttpClient, type FetchLike, type HttpOptions } from "../src/http.js";
import { Bootstrap } from "../src/rdap/bootstrap.js";

export type Json = Record<string, unknown>;

/**
 * The two protocol eras a server has to serve today. The SDK client defaults
 * to the 2025 handshake, so a test that does not ask for 2026-07-28 never
 * sends a single request in it.
 */
export const ERAS = [
  { era: "2026-07-28", mode: { pin: "2026-07-28" }, negotiated: "2026-07-28" },
  { era: "the 2025 handshake", mode: "legacy", negotiated: "2025-11-25" },
] as const;
export type EraMode = (typeof ERAS)[number]["mode"];

export function fixture(name: string): Json {
  const path = fileURLToPath(new URL(`./fixtures/${name}.json`, import.meta.url));
  return JSON.parse(readFileSync(path, "utf8")) as Json;
}

type Route = Json | Response | ((init: RequestInit) => Response | Promise<Response>);

/** A server that accepts the connection and then says nothing, the way real fetch sees it. */
export function neverAnswers(init: RequestInit): Promise<Response> {
  return new Promise((_resolve, reject) => {
    init.signal?.addEventListener("abort", () => {
      reject(init.signal?.reason as Error);
    });
  });
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/rdap+json", ...headers },
  });
}

/** What the recorded internet looks like. */
export const RECORDED: Record<string, Route> = {
  "https://data.iana.org/rdap/dns.json": fixture("bootstrap/dns"),
  "https://data.iana.org/rdap/ipv4.json": fixture("bootstrap/ipv4"),
  "https://data.iana.org/rdap/ipv6.json": fixture("bootstrap/ipv6"),
  "https://rdap.verisign.com/com/v1/domain/example.com": fixture("domain-example.com"),
  "https://rdap.verisign.com/com/v1/domain/namecheap.com": fixture("domain-namecheap.com.registry"),
  "https://rdap.namecheap.com/domain/NAMECHEAP.COM": fixture("domain-namecheap.com.registrar"),
  "https://pubapi.registry.google/rdap/domain/pages.dev": fixture("domain-pages.dev.registry"),
  "https://rdap.cloudflare.com/rdap/v1/domain/pages.dev": fixture("domain-pages.dev.registrar"),
  "https://rdap.apnic.net/ip/1.1.1.1": fixture("ip-1.1.1.1.apnic"),
  "https://rdap.arin.net/registry/ip/8.8.8.8": fixture("ip-8.8.8.8.arin"),
  "https://rdap.arin.net/registry/ip/104.19.250.10": fixture("ip-104.19.250.10.arin"),
  "https://rdap.arin.net/registry/ip/2606:4700:4700::1111": fixture("ip-2606-4700-4700--1111.arin"),
  "https://rdap.db.ripe.net/ip/193.0.6.139": fixture("ip-193.0.6.139.ripe"),
  "https://rdap.afrinic.net/rdap/ip/196.216.2.1": fixture("ip-196.216.2.1.afrinic"),
};

export interface FakeFetch extends FetchLike {
  calls: string[];
}

/** A fetch that serves routes from a table and answers 404 to everything else. */
export function fakeFetch(routes: Record<string, Route> = RECORDED): FakeFetch {
  const calls: string[] = [];
  const impl = async (url: string, init: RequestInit): Promise<Response> => {
    calls.push(url);
    init.signal?.throwIfAborted();
    const route = routes[url];
    if (route === undefined) return jsonResponse({ errorCode: 404, title: "Not Found" }, 404);
    if (typeof route === "function") return route(init);
    if (route instanceof Response) return route.clone();
    return jsonResponse(route);
  };
  return Object.assign(impl, { calls });
}

export interface FakeDnsData {
  a?: Record<string, string[]>;
  aaaa?: Record<string, string[]>;
  mx?: Record<string, MxRecord[]>;
  txt?: Record<string, string[]>;
}

/** Team Cymru answers for the addresses in the fixtures, as recorded. */
export const CYMRU_TXT: Record<string, string[]> = {
  "1.1.1.1.origin.asn.cymru.com": ["13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"],
  "8.8.8.8.origin.asn.cymru.com": ["15169 | 8.8.8.0/24 | US | arin | 2023-12-28"],
  "10.250.19.104.origin.asn.cymru.com": ["13335 | 104.19.240.0/20 | US | arin | 2014-03-28"],
  "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.origin6.asn.cymru.com": [
    "13335 | 2606:4700:4700::/48 | US | arin | 2011-11-01",
  ],
  "AS13335.asn.cymru.com": ["13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"],
  "AS15169.asn.cymru.com": ["15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"],
};

export function fakeDns(data: FakeDnsData = {}): Dns & { queries: string[] } {
  const queries: string[] = [];
  const answer = <T>(type: string, table: Record<string, T[]> | undefined, host: string): Promise<T[]> => {
    queries.push(`${type} ${host}`);
    return Promise.resolve(table?.[host] ?? []);
  };
  return {
    queries,
    resolve4: (host) => answer("A", data.a, host),
    resolve6: (host) => answer("AAAA", data.aaaa, host),
    resolveMx: (host) => answer("MX", data.mx, host),
    resolveTxt: (host) => answer("TXT", { ...CYMRU_TXT, ...data.txt }, host),
  };
}

export interface TestWorld {
  deps: Deps;
  fetch: FakeFetch;
  dns: ReturnType<typeof fakeDns>;
  sleeps: number[];
}

export function world(
  options: { routes?: Record<string, Route>; dns?: FakeDnsData; http?: HttpOptions } = {},
): TestWorld {
  const fetch = fakeFetch(options.routes ?? RECORDED);
  const dns = fakeDns(options.dns);
  const sleeps: number[] = [];
  const http = new HttpClient({
    fetch,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    minGapMs: 0,
    ...options.http,
  });
  return {
    deps: { http, bootstrap: new Bootstrap(http), dns, now: () => Date.parse("2026-12-24T12:00:00Z") },
    fetch,
    dns,
    sleeps,
  };
}
