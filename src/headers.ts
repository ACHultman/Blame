import { parse as parseHost } from "tldts";
import { UserError } from "./errors.js";
import { parseIp, specialPurpose, type ParsedIp } from "./ip.js";
import type { HeaderAnalysis, Hop } from "./schema.js";

const MAX_HEADER_BYTES = 256 * 1024;

interface Header {
  name: string;
  value: string;
}

/** Splits a raw header block into fields, undoing RFC 5322 line folding. */
function parseHeaderBlock(raw: string): Header[] {
  const headers: Header[] = [];
  const lines = raw.replace(/\r\n?/g, "\n").replace(/^\s*\n/, "").split("\n");
  for (const line of lines) {
    if (line.trim() === "") {
      // A blank line ends the headers. Whatever follows is body.
      if (headers.length > 0) break;
      continue;
    }
    const last = headers[headers.length - 1];
    if (/^[ \t]/.test(line) && last) {
      last.value += ` ${line.trim()}`;
      continue;
    }
    const match = /^([!-9;-~]+)[ \t]*:(.*)$/.exec(line);
    if (match?.[1] !== undefined) headers.push({ name: match[1].toLowerCase(), value: (match[2] ?? "").trim() });
  }
  return headers;
}

/** RFC 2047 encoded words: =?utf-8?B?...?= and =?utf-8?Q?...?= */
function decodeWords(value: string): string {
  return value
    .replace(/(\?=)\s+(=\?)/g, "$1$2")
    .replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (whole, charset: string, encoding: string, text: string) => {
      try {
        const bytes =
          encoding.toLowerCase() === "b"
            ? Buffer.from(text, "base64")
            : Buffer.from(
                text.replace(/_/g, " ").replace(/=([0-9a-fA-F]{2})/g, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16))),
                "latin1",
              );
        return new TextDecoder(charset).decode(bytes);
      } catch {
        return whole;
      }
    });
}

const IP_CHARS = /[^0-9a-fA-F:.]+/;
// Longest text form of an address: an IPv4-mapped IPv6 address written out in full.
const MAX_IP_TEXT = 45;

/**
 * The first IP address in a stretch of header text. Splits on anything that
 * cannot be part of an address and tests each piece, which is linear in the
 * input. The regex this replaced backtracked quadratically on long runs of hex
 * digits, and a sender controls every byte of a Received header.
 */
function firstIp(text: string): ParsedIp | null {
  for (const piece of text.replace(/IPv6:/gi, " ").split(IP_CHARS)) {
    const token = piece.replace(/^\.+|\.+$/g, "");
    if (token.length < 2 || token.length > MAX_IP_TEXT) continue;
    // "192.0.2.1:25": an IPv4 address with a port stuck on.
    const ip = parseIp(token) ?? parseIp(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(token)?.[1] ?? "");
    if (ip) return ip;
  }
  return null;
}

/** The contents of each (comment), without a regex that rescans on unbalanced input. */
function comments(text: string): string {
  const parts: string[] = [];
  let open = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "(") {
      if (open < 0) open = i;
    } else if (ch === ")" && open >= 0) {
      parts.push(text.slice(open + 1, i));
      open = -1;
    }
  }
  return parts.join(" ");
}

function scopeOf(ip: ParsedIp | null): Hop["ip_scope"] {
  if (!ip) return "none";
  return specialPurpose(ip) ? "private" : "public";
}

function parseReceived(value: string, index: number): Hop {
  const semicolon = value.lastIndexOf(";");
  const clauses = semicolon >= 0 ? value.slice(0, semicolon) : value;
  const dateText = semicolon >= 0 ? value.slice(semicolon + 1).trim() : "";

  // "from <helo> (<rdns> [<ip>]) by <host> with <proto> id <id> for <rcpt>"
  const byAt = clauses.search(/(^|\s)by\s/i);
  const fromPart = /^\s*from\s/i.test(clauses) ? clauses.slice(0, byAt >= 0 ? byAt : undefined) : "";
  const fromHost = /^\s*from\s+(\S+)/i.exec(fromPart)?.[1];
  const byHost = /(?:^|\s)by\s+(\S+)/i.exec(clauses)?.[1];

  // The parenthesised comment is what the receiving server observed. The
  // word straight after "from" is only what the sender said in HELO, and a
  // sender can say "[10.0.0.5]" or "paypal.com" as easily as anything else.
  const observed = comments(fromPart);
  const ip = firstIp(observed) ?? firstIp(fromPart);

  // Drop a trailing "(PST)" comment. Dates have no other use for parentheses.
  const comment = dateText.endsWith(")") ? dateText.indexOf("(") : -1;
  const time = Date.parse(comment >= 0 ? dateText.slice(0, comment) : dateText);
  const hop: Hop = { index, ip_scope: scopeOf(ip) };
  if (fromHost) hop.from_host = fromHost.replace(/^\[|\]$/g, "");
  if (ip) hop.from_ip = ip.address;
  if (byHost) hop.by_host = byHost.replace(/;$/, "");
  if (!Number.isNaN(time)) hop.timestamp = new Date(time).toISOString();
  return hop;
}

function registrable(host: string | undefined): string | null {
  return host ? parseHost(host).domain : null;
}

function first(headers: Header[], name: string): string | undefined {
  const value = headers.find((h) => h.name === name)?.value;
  return value === undefined || value === "" ? undefined : decodeWords(value);
}

/**
 * Works out which address actually delivered a message, as opposed to which
 * address the message says it came from.
 *
 * The only headers worth trusting are the ones your own mail system wrote.
 * Those are at the top. Everything underneath was supplied by the sender's
 * side and can say anything.
 */
export function analyzeHeaders(raw: string): HeaderAnalysis {
  if (Buffer.byteLength(raw) > MAX_HEADER_BYTES) {
    throw new UserError("That is more than 256 KB. Paste only the headers, not the whole message with attachments.");
  }
  const headers = parseHeaderBlock(raw);
  if (headers.length === 0) {
    throw new UserError(
      'I could not find any email headers in that. They look like "Received: from ..." lines. In most mail ' +
        'clients they are under "Show original", "View source", or "View message details".',
    );
  }

  const hops = headers.filter((h) => h.name === "received").map((h, i) => parseReceived(h.value, i));
  const caveats: string[] = [];
  let origin: HeaderAnalysis["origin"] = null;

  // 1. The receiver's SPF check names the connecting address outright.
  const spfHeader = headers.find((h) => h.name === "received-spf");
  const spfIp = parseIp(/client-ip=([0-9a-fA-F:.]+)/i.exec(spfHeader?.value ?? "")?.[1] ?? "");
  if (spfIp && !specialPurpose(spfIp)) {
    origin = {
      ip: spfIp.address,
      basis: "receiver_spf_record",
      confidence: "high",
      explanation:
        "The topmost Received-SPF header records this as the address that connected to the receiving mail " +
        "system. Receivers add that header themselves, above anything the sender wrote.",
    };
  }

  // 2. Otherwise walk the Received chain from the top and find the first hop
  //    where a public address handed the message to someone else's server.
  if (!origin) {
    const publicHops = hops.filter((h) => h.ip_scope === "public");
    const boundary = publicHops.find((h) => {
      const from = registrable(h.from_host);
      const by = registrable(h.by_host);
      return !(from && by && from === by);
    });
    const chosen = boundary ?? publicHops[publicHops.length - 1];
    if (chosen?.from_ip) {
      origin = boundary
        ? {
            ip: chosen.from_ip,
            basis: "received_chain",
            confidence: "medium",
            explanation:
              `Reading from the top, Received header ${chosen.index} is the first where a public address handed ` +
              `the message to a server in a different organisation (${chosen.by_host ?? "unnamed"}). ` +
              `Without a Received-SPF header I cannot confirm that server is yours, so check that it is.`,
          }
        : {
            ip: chosen.from_ip,
            basis: "received_chain",
            confidence: "low",
            explanation:
              "Every public hop looks like a hand-off inside one organisation. This is the oldest public address " +
              "in the chain, which is a guess.",
          };
    }
  }

  if (hops.length === 0) {
    caveats.push("There are no Received headers. Either these are not full headers or they were stripped.");
  }
  if (origin) {
    const originHop = hops.find((h) => h.from_ip === origin.ip);
    if (originHop && originHop.index < hops.length - 1) {
      caveats.push(
        `Received headers below number ${originHop.index} were written before the message reached the receiving ` +
          `system. A sender can fabricate them, and spammers do.`,
      );
    }
    caveats.push(
      "If the origin belongs to a large mail provider, the sender is one of its customers. Report to the provider " +
        "and include the full headers so they can find the account.",
    );
  }
  caveats.push("The From, Reply-To and Subject fields are whatever the sender typed. They identify nobody.");

  const dkimDomains = [
    ...new Set(
      headers
        .filter((h) => h.name === "dkim-signature")
        .map((h) => /(?:^|;)\s*d=([^;\s]+)/i.exec(h.value)?.[1]?.toLowerCase())
        .filter((d): d is string => d !== undefined),
    ),
  ];

  const authResults = headers.find((h) => h.name === "authentication-results")?.value ?? "";
  const verdict = (method: string): string | undefined =>
    new RegExp(`(?:^|[;\\s])${method}=([a-z]+)`, "i").exec(authResults)?.[1]?.toLowerCase();

  const claimedEntries = {
    from: first(headers, "from"),
    return_path: first(headers, "return-path"),
    reply_to: first(headers, "reply-to"),
    subject: first(headers, "subject"),
    date: first(headers, "date"),
    message_id: first(headers, "message-id"),
  };
  const authEntries = { spf: verdict("spf"), dkim: verdict("dkim"), dmarc: verdict("dmarc") };
  const defined = <T extends Record<string, string | undefined>>(o: T) =>
    Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as { [K in keyof T]?: string };

  return {
    origin,
    hops,
    claimed: { ...defined(claimedEntries), dkim_domains: dkimDomains },
    authentication: defined(authEntries),
    caveats,
    next_step: origin
      ? `Call who_to_blame with "${origin.ip}" to find the network operator and its abuse contact.`
      : "Get the complete headers (including every Received line) and try again.",
  };
}
