import { whoToBlame, type Deps } from "../../src/blame.js";
import type { Dns } from "../../src/dns.js";
import { DOH_RESOLVERS, dohDns, noDns, type DohResolver } from "../../src/doh.js";
import { LookupError, UserError } from "../../src/errors.js";
import { analyzeHeaders } from "../../src/headers.js";
import { HttpClient, type FetchLike } from "../../src/http.js";
import { normalizeTarget, type Target } from "../../src/input.js";
import { Bootstrap } from "../../src/rdap/bootstrap.js";
import { draftAbuseReport, type ReportInput } from "../../src/report.js";
import type { Findings, HeaderAnalysis, Report } from "../../src/schema.js";
import { BROWSER_BLOCKED, RDAP_HOSTS, RIR_HOSTS, SNAPSHOT_DATE, bootstrapBody } from "./registries.js";

/**
 * Everything the page does that is not drawing. No DOM in here, so the same
 * file runs under Node in the parity tests.
 *
 * The lookups and the header analysis are the server's own code, imported
 * from ../../src. What this file adds is the browser's side of the bargain:
 * which hosts may be contacted, a record of every request, and a plan that
 * says who will be contacted before anything is sent.
 */

export type ResolverChoice = "cloudflare" | "google" | "off";
export const RESOLVER_CHOICES: readonly ResolverChoice[] = ["cloudflare", "google", "off"];

export function resolverFor(choice: ResolverChoice): DohResolver | null {
  return DOH_RESOLVERS.find((r) => r.id === choice) ?? null;
}

/** Hosts a page built from this code may ever contact. The CSP is generated from the same lists. */
export const CONNECT_HOSTS: readonly string[] = [...RDAP_HOSTS, ...DOH_RESOLVERS.map((r) => r.host)].sort();

export interface RequestRecord {
  url: string;
  host: string;
  /** What came back: an HTTP status, or why nothing did. */
  outcome: string;
}

export interface PlannedHost {
  host: string;
  why: string;
}

export type Conditional = { hosts: string[]; why: string } | null;

export type Plan =
  | { kind: "empty" }
  | { kind: "invalid"; message: string }
  | { kind: "headers"; bytes: number }
  | {
      kind: "lookup";
      target: Target;
      reading: string;
      /** Contacted for certain, unless the answer is already cached from earlier in this visit. */
      hosts: PlannedHost[];
      /** Contacted depending on what the first answers say. */
      conditional: Conditional;
      /** Things this lookup will skip, known before it starts. */
      skipped: string[];
    };

const HEADER_NAMES =
  /^(received|return-path|delivered-to|authentication-results|arc-[a-z-]+|received-spf|dkim-signature|message-id|mime-version|content-type|x-[a-z0-9-]+|from|to|cc|subject|date|reply-to|sender):/i;

/** Email headers, or one thing to look up? Decided from the shape of the text alone. */
export function looksLikeHeaders(text: string): boolean {
  const lines = text.split(/\r\n?|\n/).filter((line) => line.trim() !== "");
  if (lines.length === 0) return false;
  const named = lines.filter((line) => HEADER_NAMES.test(line)).length;
  if (lines.length === 1) return named === 1 && !/^[a-z][a-z0-9+.-]*:\/\//i.test(lines[0] ?? "");
  return named >= 1 || lines.filter((line) => /^[A-Za-z][A-Za-z0-9-]*:[ \t]/.test(line)).length >= 2;
}

/** Why a host is not allowed, in a sentence a failed-lookup list can carry. */
function refusal(host: string): string {
  const blocked = BROWSER_BLOCKED.get(host);
  if (blocked !== undefined) {
    return (
      `${host} did not allow requests from web pages when I tested it on ${SNAPSHOT_DATE} (${blocked}), ` +
      `so this page is not permitted to contact it.`
    );
  }
  return (
    `${host} is not one of the registries this page is allowed to contact. Its Content-Security-Policy lists ` +
    `the servers IANA names for TLDs and address blocks, and nothing else.`
  );
}

export interface EngineOptions {
  /** The real network. Tests pass a recorded one. */
  fetch?: typeof fetch;
  now?: () => number;
  /** Spacing between requests to one host. Tests set 0. */
  minGapMs?: number;
}

export interface LookupResult {
  findings: Findings;
  /** Requests made for this lookup, in order. Cached answers make none. */
  requests: RequestRecord[];
  /** True when something was skipped or blocked that the MCP server, outside a browser, could do. */
  browserLimited: boolean;
}

export class Engine {
  /** Every request this page has made since it loaded. */
  readonly requests: RequestRecord[] = [];
  private readonly http: HttpClient;
  private readonly bootstrap: Bootstrap;
  private readonly resolvers = new Map<ResolverChoice, Dns>();
  private readonly realFetch: typeof fetch;
  private readonly now: () => number;
  /** Hosts the lookup in progress said it would contact. Null between lookups: nothing may be sent. */
  private permitted: Set<string> | null = null;
  private limited = false;

  constructor(options: EngineOptions = {}) {
    this.realFetch = options.fetch ?? ((input, init) => fetch(input, init));
    this.now = options.now ?? Date.now;
    this.http = new HttpClient({
      fetch: this.rdapFetch,
      now: this.now,
      // One retry, not two. A browser tab is a person waiting.
      maxRetries: 1,
      ...(options.minGapMs === undefined ? {} : { minGapMs: options.minGapMs }),
    });
    this.bootstrap = new Bootstrap(this.http);
  }

  /** The one place a request leaves the page. */
  private readonly send = async (url: string, accept: string, signal: AbortSignal | null | undefined): Promise<Response> => {
    const host = new URL(url).host;
    if (this.permitted === null || !this.permitted.has(host)) {
      // The lookup wants a host the plan did not announce: a registry linking
      // to another registry's server, say. The announcement wins.
      this.limited = true;
      throw new LookupError("blocked_url", `${host} was not in the list of hosts announced for this lookup, so nothing was sent to it.`, { url });
    }
    const record: RequestRecord = { url, host, outcome: "no answer yet" };
    this.requests.push(record);
    try {
      const response = await this.realFetch(url, {
        method: "GET",
        headers: { accept },
        // No cookies, no Referer, and nothing kept in the browser's HTTP cache.
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        mode: "cors",
        redirect: "follow",
        ...(signal ? { signal } : {}),
      });
      record.outcome = `HTTP ${response.status}`;
      return response;
    } catch (err) {
      const name = err instanceof Error ? err.name : "";
      record.outcome = name === "AbortError" || name === "TimeoutError" ? "gave up waiting" : "no readable answer";
      throw err;
    }
  };

  private readonly rdapFetch: FetchLike = async (url, init) => {
    const target = new URL(url);
    // The bootstrap files come from the bundled snapshot. IANA is not contacted.
    if (target.host === "data.iana.org") {
      const body = bootstrapBody(/\/rdap\/([a-z0-9]+)\.json$/.exec(target.pathname)?.[1] ?? "");
      return new Response(JSON.stringify(body ?? {}), { status: body ? 200 : 404 });
    }
    if (!RDAP_HOSTS.has(target.host)) {
      this.limited = true;
      throw new LookupError("blocked_url", refusal(target.host), { url });
    }
    try {
      return await this.send(url, "application/rdap+json, application/json;q=0.8", init.signal);
    } catch (err) {
      if (err instanceof LookupError) throw err;
      const name = err instanceof Error ? err.name : "";
      if (name === "AbortError" || name === "TimeoutError") throw err;
      // A browser reports a refused connection, a CORS refusal and a blocked
      // redirect the same way: no response at all. Asking again will not help.
      this.limited = true;
      throw new LookupError(
        "network_error",
        `${target.host} gave this page no readable answer. Either it is unreachable, or it does not allow ` +
          `requests from web pages (CORS), or it redirected somewhere this page may not go.`,
        { url, retryable: false, cause: err },
      );
    }
  };

  private dns(choice: ResolverChoice): Dns {
    let dns = this.resolvers.get(choice);
    if (!dns) {
      const resolver = resolverFor(choice);
      dns = resolver
        ? dohDns(resolver, { fetch: (url, init) => this.send(url, "application/dns-json", init.signal), now: this.now })
        : noDns();
      this.resolvers.set(choice, dns);
    }
    return dns;
  }

  private deps(choice: ResolverChoice): Deps {
    return { http: this.http, bootstrap: this.bootstrap, dns: this.dns(choice), now: this.now };
  }

  /**
   * Who a lookup would contact, worked out from the text and the bundled
   * registry map. Makes no requests. The lookup itself is then held to this
   * list: a host that is not on it gets nothing.
   */
  async plan(input: string, choice: ResolverChoice): Promise<Plan> {
    if (input.trim() === "") return { kind: "empty" };
    if (looksLikeHeaders(input)) return { kind: "headers", bytes: new TextEncoder().encode(input).length };

    let target: Target;
    try {
      target = normalizeTarget(input);
    } catch (err) {
      if (err instanceof UserError) return { kind: "invalid", message: err.message };
      throw err;
    }
    const resolver = resolverFor(choice);
    const hosts: PlannedHost[] = [];
    const skipped: string[] = [];

    if (target.kind === "ip" && target.ip) {
      const service = await this.bootstrap.forIp(target.ip);
      if (service.base) {
        hosts.push({ host: new URL(service.base).host, why: `the regional registry for ${target.ip.address}: who the block is registered to, and its abuse contact` });
      } else {
        skipped.push(`No regional registry is listed for ${target.ip.address}.`);
      }
      if (resolver) {
        hosts.push({ host: resolver.host, why: `DNS, run by ${resolver.operator}: which network announces the address (a TXT query to Team Cymru's zone, with the address in it)` });
      } else {
        skipped.push("DNS is off, so I will not learn which network announces the address. The registry lookup does not need it.");
      }
      return { kind: "lookup", target, reading: `an IP address, ${target.ip.address}`, hosts, conditional: this.redirects(hosts), skipped };
    }

    const host = target.host ?? "";
    const registrable = target.registrableDomain ?? host;
    const tld = registrable.slice(registrable.lastIndexOf(".") + 1);
    const service = await this.bootstrap.forDomain(registrable);
    if (service.base === null) {
      skipped.push(`The .${tld} registry publishes no RDAP service, so there is no registrar lookup to make.`);
    } else {
      const registry = new URL(service.base).host;
      if (RDAP_HOSTS.has(registry)) {
        hosts.push({ host: registry, why: `the .${tld} registry: the registrar of ${registrable} and its abuse contact` });
      } else {
        skipped.push(`The .${tld} registry's server, ${refusal(registry)}`);
      }
    }
    let conditional: Conditional = null;
    if (resolver) {
      hosts.push({
        host: resolver.host,
        why: `DNS, run by ${resolver.operator}: the addresses and mail servers of ${host}, and which network announces each address`,
      });
      conditional = {
        hosts: [...RIR_HOSTS],
        why: "whichever regional registries hold the addresses DNS returns: who runs the hosting and mail networks, and their abuse contacts",
      };
    } else {
      skipped.push(`DNS is off, so I will not resolve ${host}. That leaves out the hosting network and the mail operator, which is most of the answer.`);
    }
    skipped.push("The registrar's own RDAP server, which the registry may link to. It holds registrant details, and this page does not ask for them.");
    const kind = target.inputKind === "url" ? "a URL" : target.inputKind === "email" ? "an email address" : "a domain";
    const reading = target.inputKind === "domain" && host === registrable ? `a domain, ${host}` : `${kind}. I will look up ${host}`;
    return { kind: "lookup", target, reading, hosts, conditional, skipped };
  }

  /** A registry may hand an address on to the registry it was transferred to. */
  private redirects(hosts: PlannedHost[]): Conditional {
    const others = RIR_HOSTS.filter((rir) => !hosts.some((h) => h.host === rir));
    if (others.length === RIR_HOSTS.length || others.length === 0) return null;
    return { hosts: others, why: "another regional registry, only if this one says the block was transferred there" };
  }

  private async within<T>(plan: Plan, run: () => Promise<T>): Promise<{ value: T; requests: RequestRecord[]; browserLimited: boolean }> {
    if (this.permitted !== null) throw new UserError("A lookup is already running. Wait for it to finish.");
    if (plan.kind !== "lookup") throw new UserError("There is nothing to look up in that.");
    const before = this.requests.length;
    this.limited = false;
    this.permitted = new Set([...plan.hosts.map((h) => h.host), ...(plan.conditional?.hosts ?? [])]);
    try {
      const value = await run();
      return { value, requests: this.requests.slice(before), browserLimited: this.limited };
    } finally {
      this.permitted = null;
    }
  }

  /** The server's who_to_blame, restricted to the hosts the plan announced. */
  async lookup(plan: Plan, choice: ResolverChoice, signal?: AbortSignal): Promise<LookupResult> {
    if (plan.kind !== "lookup") throw new UserError("There is nothing to look up in that.");
    const done = await this.within(plan, () => whoToBlame(plan.target.input, this.deps(choice), signal));
    return { findings: done.value, requests: done.requests, browserLimited: done.browserLimited || choice === "off" };
  }

  /** The server's parse_email_headers. Synchronous, local, and it has no way to make a request. */
  headers(raw: string): HeaderAnalysis {
    return analyzeHeaders(raw);
  }

  /**
   * The server's draft_abuse_report, with addresses defanged. It repeats the
   * lookup, which is answered from this visit's cache when the lookup has just
   * been done, and is held to the same plan either way.
   */
  async draft(input: ReportInput, choice: ResolverChoice, signal?: AbortSignal): Promise<{ report: Report; requests: RequestRecord[] }> {
    // For spam with headers the report is addressed to whoever runs the
    // sending address, not the target. The plan has to be for that address.
    let target = input.target;
    if (input.incident_type === "spam" && input.evidence.email_headers) {
      try {
        target = analyzeHeaders(input.evidence.email_headers).origin?.ip ?? target;
      } catch {
        // draftAbuseReport says so itself, in the draft's warnings.
      }
    }
    const plan = await this.plan(target, choice);
    const done = await this.within(plan, () => draftAbuseReport({ ...input, defang_addresses: true }, this.deps(choice), signal));
    return { report: done.value, requests: done.requests };
  }
}
