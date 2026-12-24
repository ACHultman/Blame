import type { Dns } from "./dns.js";
import { reverseLabels, type ParsedIp } from "./ip.js";

export interface AsnInfo {
  number: number;
  /** The announced prefix that covers the address. */
  prefix?: string;
  /** AS name as registered, e.g. "CLOUDFLARENET - Cloudflare, Inc., US". */
  name?: string;
  country?: string;
}

/**
 * RDAP says who an address block is registered to. It does not reliably say
 * which network announces it in BGP, and that is often the more useful answer.
 * Team Cymru publishes that mapping over DNS:
 *
 *   4.3.2.1.origin.asn.cymru.com  TXT  "ASN | prefix | CC | registry | date"
 *   AS<n>.asn.cymru.com           TXT  "ASN | CC | registry | date | name"
 */
export async function lookupAsn(ip: ParsedIp, dns: Dns): Promise<AsnInfo | null> {
  const zone = ip.version === 4 ? "origin.asn.cymru.com" : "origin6.asn.cymru.com";
  const [origin] = await dns.resolveTxt(`${reverseLabels(ip)}.${zone}`);
  if (!origin) return null;

  const [asnField, prefix, country] = origin.split("|").map((f) => f.trim());
  // Multi-origin prefixes list several ASNs separated by spaces. Take the first.
  const number = Number(asnField?.split(/\s+/)[0]);
  if (!Number.isInteger(number) || number <= 0) return null;

  const info: AsnInfo = { number };
  if (prefix) info.prefix = prefix;
  if (country) info.country = country;

  try {
    const [description] = await dns.resolveTxt(`AS${number}.asn.cymru.com`);
    const name = description?.split("|")[4]?.trim();
    if (name) info.name = name;
  } catch {
    // The number alone is still worth having.
  }
  return info;
}
