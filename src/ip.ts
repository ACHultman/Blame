export type IpVersion = 4 | 6;

export interface ParsedIp {
  version: IpVersion;
  /** Canonical text form: dotted quad, or RFC 5952 compressed IPv6. */
  address: string;
  /** The address as an integer. 32 bits for v4, 128 for v6. */
  value: bigint;
}

export interface Cidr {
  version: IpVersion;
  base: bigint;
  length: number;
}

const V4_BITS = 32;
const V6_BITS = 128;

function parseV4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    // No leading zeros: "010" is octal to some parsers and decimal to others.
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function parseV6(text: string): bigint | null {
  let head = text;
  let embeddedV4: bigint | null = null;

  // Trailing dotted quad, as in ::ffff:192.0.2.1
  const lastColon = head.lastIndexOf(":");
  const tail = head.slice(lastColon + 1);
  if (tail.includes(".")) {
    embeddedV4 = parseV4(tail);
    if (embeddedV4 === null) return null;
    head = head.slice(0, lastColon + 1) + "0:0";
  }

  const halves = head.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;

  const groups = [...left, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...right];
  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    value = (value << 16n) | BigInt(parseInt(group, 16));
  }
  if (embeddedV4 !== null) value = (value & ~0xffffffffn) | embeddedV4;
  return value;
}

function formatV4(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 0xffn)).join(".");
}

/** RFC 5952: lowercase, no leading zeros, longest zero run (2+ groups) collapsed. */
function formatV6(value: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));

  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }

  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

/**
 * Parses a strict textual IP address. No octal, no hex, no "127.1" shorthand:
 * those go through the URL parser in input.ts first, which normalizes them.
 */
export function parseIp(text: string): ParsedIp | null {
  // Written out instead of calling node:net's isIP, so the same code runs in a browser.
  if (text.length > 45) return null;
  if (!text.includes(":")) {
    const v4 = parseV4(text);
    return v4 === null ? null : { version: 4, address: formatV4(v4), value: v4 };
  }
  const value = parseV6(text);
  if (value === null) return null;
  // An IPv4-mapped address is an IPv4 address wearing a costume.
  if (value >> 32n === 0xffffn) {
    const v4 = value & 0xffffffffn;
    return { version: 4, address: formatV4(v4), value: v4 };
  }
  return { version: 6, address: formatV6(value), value };
}

export function parseCidr(text: string): Cidr | null {
  const slash = text.indexOf("/");
  if (slash < 0) return null;
  const ip = parseIp(text.slice(0, slash));
  const length = Number(text.slice(slash + 1));
  if (!ip || !Number.isInteger(length) || length < 0) return null;
  if (length > (ip.version === 4 ? V4_BITS : V6_BITS)) return null;
  return { version: ip.version, base: ip.value, length };
}

export function cidrContains(cidr: Cidr, ip: ParsedIp): boolean {
  if (cidr.version !== ip.version) return false;
  const bits = BigInt((cidr.version === 4 ? V4_BITS : V6_BITS) - cidr.length);
  return cidr.base >> bits === ip.value >> bits;
}

interface SpecialRange {
  cidr: string;
  what: string;
}

// IANA special-purpose registries (RFC 6890 and friends). Nobody outside your own
// network can be blamed for traffic from these.
const SPECIAL_RANGES: SpecialRange[] = [
  { cidr: "0.0.0.0/8", what: 'the "this network" range (RFC 791)' },
  { cidr: "10.0.0.0/8", what: "a private address (RFC 1918)" },
  { cidr: "100.64.0.0/10", what: "carrier-grade NAT shared address space (RFC 6598)" },
  { cidr: "127.0.0.0/8", what: "a loopback address" },
  { cidr: "169.254.0.0/16", what: "a link-local address (RFC 3927)" },
  { cidr: "172.16.0.0/12", what: "a private address (RFC 1918)" },
  { cidr: "192.0.0.0/24", what: "reserved for IETF protocol assignments (RFC 6890)" },
  { cidr: "192.0.2.0/24", what: "a documentation address (TEST-NET-1, RFC 5737)" },
  { cidr: "192.88.99.0/24", what: "the deprecated 6to4 relay range (RFC 7526)" },
  { cidr: "192.168.0.0/16", what: "a private address (RFC 1918)" },
  { cidr: "198.18.0.0/15", what: "reserved for benchmarking (RFC 2544)" },
  { cidr: "198.51.100.0/24", what: "a documentation address (TEST-NET-2, RFC 5737)" },
  { cidr: "203.0.113.0/24", what: "a documentation address (TEST-NET-3, RFC 5737)" },
  { cidr: "224.0.0.0/4", what: "a multicast address" },
  { cidr: "240.0.0.0/4", what: "reserved address space (RFC 1112), including broadcast" },
  { cidr: "::/128", what: "the unspecified address" },
  { cidr: "::1/128", what: "the loopback address" },
  { cidr: "64:ff9b::/96", what: "a NAT64 translation address (RFC 6052)" },
  { cidr: "64:ff9b:1::/48", what: "a local-use NAT64 address (RFC 8215)" },
  { cidr: "100::/64", what: "the discard-only prefix (RFC 6666)" },
  { cidr: "2001:db8::/32", what: "a documentation address (RFC 3849)" },
  { cidr: "3fff::/20", what: "a documentation address (RFC 9637)" },
  { cidr: "fc00::/7", what: "a unique local address (RFC 4193), the IPv6 equivalent of a private address" },
  { cidr: "fe80::/10", what: "a link-local address" },
  { cidr: "ff00::/8", what: "a multicast address" },
];

const PARSED_SPECIAL = SPECIAL_RANGES.map((r) => {
  const cidr = parseCidr(r.cidr);
  if (!cidr) throw new Error(`bad special range ${r.cidr}`);
  return { ...r, parsed: cidr };
});

const GLOBAL_UNICAST_V6 = parseCidr("2000::/3");

/**
 * Returns a description of why this address has no public owner, or null if it
 * is an ordinary globally routable address.
 */
export function specialPurpose(ip: ParsedIp): string | null {
  for (const range of PARSED_SPECIAL) {
    if (cidrContains(range.parsed, ip)) return `${range.what}, in ${range.cidr}`;
  }
  if (ip.version === 6 && GLOBAL_UNICAST_V6 && !cidrContains(GLOBAL_UNICAST_V6, ip)) {
    return "outside the IPv6 global unicast range (2000::/3)";
  }
  return null;
}

/** The reversed-label form used by DNS-based lookups such as Team Cymru's. */
export function reverseLabels(ip: ParsedIp): string {
  if (ip.version === 4) return ip.address.split(".").reverse().join(".");
  return ip.value.toString(16).padStart(32, "0").split("").reverse().join(".");
}
