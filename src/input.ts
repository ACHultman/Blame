import { parse as parseHost } from "tldts";
import { UserError } from "./errors.js";
import { parseIp, specialPurpose, type ParsedIp } from "./ip.js";
import { hostToUnicode } from "./punycode.js";

export type InputKind = "domain" | "ip" | "email" | "url";

export interface Target {
  /** What the caller typed, trimmed. */
  input: string;
  inputKind: InputKind;
  /** What we will actually look up. */
  kind: "domain" | "ip";
  /** ASCII (punycode) hostname, lowercase. Absent for IP targets. */
  host?: string;
  /** Unicode form of the host, when it differs from the ASCII form. */
  unicodeHost?: string;
  /** The name a registrar sold: example.co.uk for mail.example.co.uk. */
  registrableDomain?: string;
  /**
   * Set when the host sits under a suffix that a company hands out to its
   * customers (github.io, pages.dev). The company can take the content down.
   */
  hostingSuffix?: string;
  ip?: ParsedIp;
  /** Things worth telling the user about how the input was interpreted. */
  notes: string[];
}

const MAX_INPUT_LENGTH = 2048;

// Names that resolve nowhere public. RFC 2606, RFC 6761, RFC 6762, RFC 7686,
// RFC 8375, RFC 9476, plus ICANN's .internal reservation.
const SPECIAL_USE_TLDS = new Set([
  "local",
  "localhost",
  "internal",
  "test",
  "example",
  "invalid",
  "onion",
  "alt",
  "lan",
  "home",
  "corp",
]);

/**
 * People in security paste "defanged" indicators so nothing clickable ends up
 * in a ticket: hxxps://evil[.]example/login. Undo that before parsing.
 */
function refang(text: string): { text: string; changed: boolean } {
  const out = text
    .replace(/^h(xx|XX|\*\*)p(s?)(:|\[:\])\/\//, "http$2://")
    .replace(/\[:\/\/\]/g, "://")
    .replace(/\[:\]/g, ":")
    .replace(/\s*[[({]\s*(\.|dot)\s*[\])}]\s*/gi, ".")
    .replace(/\s*[[({]\s*(@|at)\s*[\])}]\s*/gi, "@");
  return { text: out, changed: out !== text };
}

function rejectSpecialIp(ip: ParsedIp, shown: string): never {
  const reason = specialPurpose(ip) ?? "not publicly routable";
  throw new UserError(
    `${shown} is ${reason}. Nobody on the public internet is registered as responsible for it, ` +
      `so there is no one to report it to. If it showed up in your logs, it came from inside your own ` +
      `network or was rewritten by NAT or a proxy on the way in. Look for the public address the traffic ` +
      `arrived from (your firewall or the X-Forwarded-For header may have it) and ask again with that.`,
  );
}

function ipTarget(input: string, inputKind: InputKind, ip: ParsedIp, notes: string[]): Target {
  if (specialPurpose(ip)) rejectSpecialIp(ip, ip.address);
  if (ip.address !== input && inputKind === "ip") notes.push(`Read "${input}" as ${ip.address}.`);
  return { input, inputKind, kind: "ip", ip, notes };
}

/**
 * Turns whatever the user pasted (a domain, an IP, an email address, a URL,
 * possibly defanged, possibly with a port or a path) into one thing to look up.
 * Throws UserError with an explanation when there is nothing public to look up.
 */
export function normalizeTarget(raw: string): Target {
  const notes: string[] = [];
  let text = raw.trim().replace(/^[<"'`]+|[>"'`,;]+$/g, "").trim();

  if (text === "") throw new UserError("Give me a domain, IP address, email address, or URL to look up.");
  if (text.length > MAX_INPUT_LENGTH) {
    throw new UserError(`That input is ${text.length} characters long. I only need the domain, IP, email, or URL.`);
  }
  const input = text;
  const refanged = refang(text);
  if (refanged.changed) {
    text = refanged.text;
    notes.push("Input was defanged. I put the dots back before looking it up.");
  }
  if (/[\s\p{Cc}]/u.test(text)) {
    throw new UserError(
      "That input contains whitespace or control characters. Pass a single domain, IP, email address, or URL. " +
        "For raw email headers, use parse_email_headers.",
    );
  }

  // Bare IP addresses, including IPv6 that the URL parser would choke on.
  const bareIp = parseIp(text.replace(/^\[|\]$/g, ""));
  if (bareIp) return ipTarget(input, "ip", bareIp, notes);
  if (text.includes("%") && /^[0-9a-f:]+%/i.test(text)) {
    throw new UserError(`${text} has an IPv6 zone identifier, so it is a link-local address on your own machine.`);
  }

  let inputKind: InputKind;
  let hostPart: string;

  if (/^mailto:/i.test(text)) text = text.slice("mailto:".length).split("?")[0] ?? "";

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    inputKind = "url";
    hostPart = text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  } else if (/^[^@/?#]+@[^@/?#:]+$/.test(text)) {
    inputKind = "email";
    hostPart = text.slice(text.lastIndexOf("@") + 1);
  } else {
    // A bare host, maybe with a port or path stuck on: example.com:8443/login
    inputKind = /[/?#]/.test(text) ? "url" : "domain";
    hostPart = text;
  }

  // The WHATWG URL parser does the hard parts: userinfo, ports, IDNA, and the
  // odd IPv4 spellings (0x7f.1, 2130706433) that exist mostly to dodge filters.
  let hostname: string;
  try {
    hostname = new URL(`http://${hostPart}`).hostname;
  } catch {
    throw new UserError(`I could not find a valid hostname or IP address in "${input}".`);
  }
  hostname = hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (hostname === "") throw new UserError(`I could not find a hostname in "${input}".`);

  const ip = parseIp(hostname);
  if (ip) {
    if (inputKind === "email") notes.push("The email address uses an IP literal instead of a domain.");
    if (inputKind === "domain") inputKind = "ip";
    if (specialPurpose(ip)) rejectSpecialIp(ip, `${ip.address} (from "${input}")`);
    if (inputKind === "ip" && ip.address !== input) notes.push(`Read "${input}" as ${ip.address}.`);
    return { input, inputKind, kind: "ip", ip, notes };
  }

  const tld = hostname.slice(hostname.lastIndexOf(".") + 1);
  if (!hostname.includes(".") || SPECIAL_USE_TLDS.has(tld) || hostname.endsWith(".home.arpa")) {
    throw new UserError(
      `"${hostname}" is not a name on the public internet (single-label and special-use names such as ` +
        `.local, .internal, .test and .example are reserved). There is no public registration to look up.`,
    );
  }

  const icann = parseHost(hostname);
  if (!icann.domain || !icann.isIcann) {
    const why =
      icann.publicSuffix === hostname
        ? `"${hostname}" is a public suffix, not a registered domain. Add the label in front of it.`
        : `"${hostname}" does not end in a top-level domain I recognise.`;
    throw new UserError(`${why} I need something like example.com.`);
  }

  const target: Target = {
    input,
    inputKind,
    kind: "domain",
    host: hostname,
    registrableDomain: icann.domain,
    notes,
  };

  const unicode = hostToUnicode(hostname);
  if (unicode && unicode !== hostname) {
    target.unicodeHost = unicode;
    notes.push(
      `Internationalized name: "${unicode}" is "${hostname}" on the wire. Lookalike characters are a common ` +
        `phishing trick, so compare it carefully with the name you expected.`,
    );
  }

  // Second opinion with the "private" half of the Public Suffix List, which
  // lists suffixes that companies hand out to customers.
  const withPrivate = parseHost(hostname, { allowPrivateDomains: true });
  if (withPrivate.isPrivate && withPrivate.publicSuffix && withPrivate.publicSuffix !== hostname) {
    target.hostingSuffix = withPrivate.publicSuffix;
    notes.push(
      `${hostname} is a customer name under ${withPrivate.publicSuffix}. Whoever runs ${withPrivate.publicSuffix} ` +
        `controls that name and can remove it, so their abuse process is usually the fastest route.`,
    );
  }

  if (inputKind === "email") {
    notes.push(
      "A From address proves nothing about who sent a message. It is trivially forged. This lookup tells you " +
        `who runs ${hostname}, which matters if the domain itself is the problem. To find who actually sent ` +
        "an email, pass its full headers to parse_email_headers and look up the originating IP.",
    );
  }

  return target;
}
