import snapshot from "../data/registries.json";

/**
 * The registry map, bundled. IANA publishes which RDAP server answers for
 * each TLD and each address block. The server fetches those files. The page
 * carries a copy instead, for two reasons: the set of hosts a page may
 * contact is fixed in its Content-Security-Policy when it is built, so a
 * fresher map could not reach a new server anyway, and it is one fewer
 * third party that hears from the visitor.
 *
 * Each domain registry was also asked, once, whether it allows requests from
 * web pages (CORS). The ones that do not are kept in the map so the page can
 * say "this registry does not talk to browsers" and not "no such registry".
 */
interface Snapshot {
  generated: string;
  iana: { dns: string; ipv4: string; ipv6: string };
  dns: Record<string, { tlds: string[]; cors: boolean; note?: string }>;
  ipv4: Record<string, string[]>;
  ipv6: Record<string, string[]>;
}

const data = snapshot as Snapshot;

export const SNAPSHOT_DATE = data.generated;
export const IANA_PUBLICATION = data.iana;

type Service = [entries: string[], urls: string[]];

const services = {
  dns: Object.entries(data.dns).map(([url, { tlds }]): Service => [tlds, [url]]),
  ipv4: Object.entries(data.ipv4).map(([url, prefixes]): Service => [prefixes, [url]]),
  ipv6: Object.entries(data.ipv6).map(([url, prefixes]): Service => [prefixes, [url]]),
};

/** The body IANA would have sent for /rdap/<name>.json, rebuilt from the snapshot. */
export function bootstrapBody(name: string): { services: Service[] } | null {
  return name === "dns" || name === "ipv4" || name === "ipv6" ? { services: services[name] } : null;
}

const hostOf = (url: string): string => new URL(url).host;

/** The regional internet registries. All five answered with CORS headers. */
export const RIR_HOSTS: readonly string[] = [...new Set([...Object.keys(data.ipv4), ...Object.keys(data.ipv6)].map(hostOf))].sort();

/** Domain registries that allow requests from a web page. */
export const REGISTRY_HOSTS: readonly string[] = Object.entries(data.dns)
  .filter(([, entry]) => entry.cors)
  .map(([url]) => hostOf(url))
  .sort();

/** Domain registries that IANA lists and that did not allow a web page to read their answer. */
export const BROWSER_BLOCKED: ReadonlyMap<string, string> = new Map(
  Object.entries(data.dns)
    .filter(([, entry]) => !entry.cors)
    .map(([url, entry]) => [hostOf(url), entry.note ?? "no CORS header"]),
);

export const RDAP_HOSTS: ReadonlySet<string> = new Set([...RIR_HOSTS, ...REGISTRY_HOSTS]);
