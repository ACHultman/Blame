import { parse as parseHost } from "tldts";
import { UserError } from "./errors.js";
import { parseIp, specialPurpose, type ParsedIp } from "./ip.js";
import type { HeaderAnalysis, Hop } from "./schema.js";
import { describeHidden, readHostname, visible } from "./text.js";

const MAX_HEADER_BYTES = 256 * 1024;
/** Longest value echoed back for a claimed field or a host name. */
const MAX_FIELD = 500;
const MAX_HOST = 255;
/** Real mail has a handful of Received lines. More than this is padding, and it is not echoed back. */
const MAX_HOPS = 50;

interface Header {
  name: string;
  value: string;
  /** Position in the block. 0 is the top, which is the newest. */
  pos: number;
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
    if (match?.[1] !== undefined) {
      headers.push({ name: match[1].toLowerCase(), value: (match[2] ?? "").trim(), pos: headers.length });
    }
  }
  return headers;
}

const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/**
 * Base64 to bytes, forgiving in the way Node's Buffer is: characters outside
 * the alphabet are skipped, the URL-safe pair is accepted, padding is optional.
 * Written out because Buffer does not exist in a browser and atob throws on
 * the input mail software actually produces.
 */
function base64Bytes(text: string): Uint8Array {
  const out: number[] = [];
  let bits = 0;
  let held = 0;
  for (const ch of text) {
    if (ch === "=") break;
    const value = BASE64.indexOf(ch === "-" ? "+" : ch === "_" ? "/" : ch);
    if (value < 0) continue;
    held = (held << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((held >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

function latin1Bytes(text: string): Uint8Array {
  return Uint8Array.from(text, (ch) => ch.charCodeAt(0) & 0xff);
}

/** RFC 2047 encoded words: =?utf-8?B?...?= and =?utf-8?Q?...?= */
function decodeWords(value: string): string {
  return value
    .replace(/(\?=)\s+(=\?)/g, "$1$2")
    .replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (whole, charset: string, encoding: string, text: string) => {
      try {
        const bytes =
          encoding.toLowerCase() === "b"
            ? base64Bytes(text)
            : latin1Bytes(
                text.replace(/_/g, " ").replace(/=([0-9a-fA-F]{2})/g, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16))),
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
function commentList(text: string): string[] {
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
  return parts;
}

function scopeOf(ip: ParsedIp | null): Hop["ip_scope"] {
  if (!ip) return "none";
  return specialPurpose(ip) ? "private" : "public";
}

const HOSTNAME = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$/i;

/**
 * The reverse-DNS name the receiving server looked up for the connecting
 * address, where the line records one. Postfix, sendmail and Gmail write
 * "from HELO (rdns [ip])". A server that could not confirm the name writes
 * "unknown" or "(may be forged)", and that counts as no name at all.
 */
function reverseName(comments: string[]): string | undefined {
  const first = comments[0];
  if (first === undefined || first.length > 400 || /may be forged/i.test(comments.join(" ").slice(0, 800))) return undefined;
  const tokens = first.trim().split(/\s+/, 4);
  const name = tokens[0]?.replace(/\.$/, "") ?? "";
  // Only the shape "name [address]": the name comes first and the address follows it.
  if (tokens.length < 2 || !(tokens[1] ?? "").startsWith("[")) return undefined;
  if (name.length > MAX_HOST || !HOSTNAME.test(name) || name.toLowerCase() === "unknown" || parseIp(name)) return undefined;
  return name.toLowerCase();
}

interface ParsedHop {
  hop: Hop;
  pos: number;
  ip: ParsedIp | null;
  time: number | null;
}

function parseReceived(header: Header, index: number): ParsedHop {
  const value = header.value;
  const semicolon = value.lastIndexOf(";");
  const clauses = semicolon >= 0 ? value.slice(0, semicolon) : value;
  const dateText = semicolon >= 0 ? value.slice(semicolon + 1).trim() : "";

  // "from <helo> (<rdns> [<ip>]) by <host> with <proto> id <id> for <rcpt>"
  const byAt = clauses.search(/(^|\s)by\s/i);
  const fromPart = /^\s*from\s/i.test(clauses) ? clauses.slice(0, byAt >= 0 ? byAt : undefined) : "";
  const fromHost = /^\s*from\s+(\S+)/i.exec(fromPart)?.[1];
  const byPart = byAt >= 0 ? clauses.slice(byAt, byAt + 600) : "";
  const byHost = /(?:^|\s)by\s+(\S+)/i.exec(byPart)?.[1];
  const protocol = /\swith\s+([A-Za-z0-9-]{1,24})(?:\s|$)/.exec(byPart)?.[1];

  // The parenthesised comment is what the receiving server observed. The
  // word straight after "from" is only what the sender said in HELO, and a
  // sender can say "[10.0.0.5]" or "paypal.com" as easily as anything else.
  const observed = commentList(fromPart);
  const ip = firstIp(observed.join(" ")) ?? firstIp(fromPart);
  const rdns = reverseName(observed);

  // Drop a trailing "(PST)" comment. Dates have no other use for parentheses.
  const comment = dateText.endsWith(")") ? dateText.indexOf("(") : -1;
  const time = Date.parse(comment >= 0 ? dateText.slice(0, comment) : dateText);
  const hop: Hop = { index, ip_scope: scopeOf(ip), trust: "claimed" };
  if (fromHost) hop.from_host = visible(fromHost.replace(/^\[|\]$/g, ""), { maxLength: MAX_HOST });
  if (rdns) hop.from_rdns = rdns;
  if (ip) hop.from_ip = ip.address;
  if (byHost) hop.by_host = visible(byHost.replace(/;$/, ""), { maxLength: MAX_HOST });
  if (protocol) hop.protocol = protocol;
  if (!Number.isNaN(time)) hop.timestamp = new Date(time).toISOString();
  return { hop, pos: header.pos, ip, time: Number.isNaN(time) ? null : time };
}

function registrable(host: string | undefined): string | null {
  return host ? parseHost(host).domain : null;
}

function first(headers: Header[], name: string): string | undefined {
  const value = headers.find((h) => h.name === name)?.value;
  return value === undefined || value === "" ? undefined : visible(decodeWords(value), { maxLength: MAX_FIELD });
}

/** The address a record names straight after a marker such as "client-ip=". */
function ipAfter(text: string, lower: string, marker: string): ParsedIp | null {
  const at = lower.indexOf(marker);
  if (at < 0) return null;
  return firstIp(text.slice(at + marker.length, at + marker.length + MAX_IP_TEXT + 8).split(/[\s;)]/, 1)[0] ?? "");
}

interface ClientRecord {
  ip: ParsedIp;
  pos: number;
  /** The header's name as a person would write it. */
  header: string;
}

const RECORD_HEADERS: Record<string, string> = {
  "received-spf": "Received-SPF",
  "authentication-results": "Authentication-Results",
  "arc-authentication-results": "ARC-Authentication-Results",
};

/**
 * Receivers write down the address that connected to them when they check SPF:
 * "client-ip=" in Received-SPF, "sender IP is" or "designates ... as permitted
 * sender" in Authentication-Results. So can a sender, in a header of the same
 * name further down. This only collects them. Which one to believe is decided
 * by where it sits.
 */
function clientRecords(headers: Header[]): ClientRecord[] {
  const out: ClientRecord[] = [];
  for (const h of headers) {
    const label = RECORD_HEADERS[h.name];
    if (!label) continue;
    const lower = h.value.toLowerCase();
    const ip =
      ipAfter(h.value, lower, "client-ip=") ??
      ipAfter(h.value, lower, "sender ip is ") ??
      ipAfter(h.value, lower, "does not designate ") ??
      ipAfter(h.value, lower, "designates ");
    if (ip && !specialPurpose(ip)) out.push({ ip, pos: h.pos, header: label });
  }
  return out;
}

/**
 * Mailbox providers whose own servers always stamp an SPF result, with the
 * connecting address in it, on mail arriving from outside, and whose internal
 * relays use public addresses. When the top Received line was written by one
 * of these, the topmost such stamp is theirs: a sender's copy can only ever
 * sit below it. Keyed by the registrable domain of the server names.
 */
const STAMPING_RECEIVERS: Record<string, string> = {
  "outlook.com": "Exchange Online",
};

/** The addr-spec of a From-style field: what is inside the last <>, or the bare address. */
function addressIn(value: string | undefined): { address: string; domain: string; display: string } | null {
  if (!value) return null;
  const open = value.lastIndexOf("<");
  const close = value.indexOf(">", open + 1);
  const address = (open >= 0 && close > open ? value.slice(open + 1, close) : value).trim();
  const at = address.lastIndexOf("@");
  if (at <= 0 || at === address.length - 1 || /\s/.test(address) || address.length > 320) return null;
  return {
    address,
    domain: address.slice(at + 1).toLowerCase(),
    display: open > 0 ? value.slice(0, open).trim().replace(/^"|"$/g, "") : "",
  };
}

type Origin = NonNullable<HeaderAnalysis["origin"]>;

const ordinal = (index: number): string => `Received line ${index}`;

/**
 * Works out which address actually delivered a message, as opposed to which
 * address the message says it came from.
 *
 * The rule that everything else follows from: mail servers add their lines at
 * the top. The top Received line was written by the system the message ended
 * up in. Walking down from there, each line was written by the server named
 * in the line above it, so the chain can be trusted exactly as far as those
 * servers can. The first public address that one of them recorded is a fact.
 * Everything beneath that line was supplied by whoever was at that address,
 * and can say anything, including that an uninvolved network sent it.
 *
 * So the origin never moves below an observed public address because of what
 * a name says. It moves only on evidence the sender could not have written.
 */
export function analyzeHeaders(raw: string): HeaderAnalysis {
  if (new TextEncoder().encode(raw).length > MAX_HEADER_BYTES) {
    throw new UserError("That is more than 256 KB. Paste only the headers, not the whole message with attachments.");
  }
  const headers = parseHeaderBlock(raw);
  if (headers.length === 0) {
    throw new UserError(
      'I could not find any email headers in that. They look like "Received: from ..." lines. In most mail ' +
        'clients they are under "Show original", "View source", or "View message details".',
    );
  }

  const parsed = headers.filter((h) => h.name === "received").map((h, i) => parseReceived(h, i));
  const hops = parsed.map((p) => p.hop);
  const caveats: string[] = [];
  const warnings: string[] = [];
  let origin: HeaderAnalysis["origin"] = null;

  const records = clientRecords(headers);
  const record = records[0];
  const publicAt = parsed.map((p, i) => (p.hop.ip_scope === "public" ? i : -1)).filter((i) => i >= 0);
  const handoff = publicAt[0];
  const nextPublic = (after: number): number | undefined => publicAt.find((i) => i > after);

  /** Index of the last Received line known, or assumed, to be written by the receiving side. */
  let boundary = -1;
  /** Lines from here to the boundary rest on an assumption, not on an observation. */
  let assumedFrom = -1;

  const sameOrg = (a: string | undefined, b: string | undefined): boolean => {
    const left = registrable(a);
    return left !== null && left === registrable(b);
  };
  const posOf = (index: number): number => parsed[index]?.pos ?? -1;

  if (handoff === undefined) {
    // No Received line carries a public address, so every line is an internal step.
    boundary = parsed.length - 1;
    // A client-address record is all there is.
    if (record) {
      const aboveEverything = parsed[0] !== undefined && record.pos < parsed[0].pos;
      origin = {
        ip: record.ip.address,
        basis: "receiver_spf_record",
        confidence: aboveEverything ? "high" : "medium",
        explanation: aboveEverything
          ? `A ${record.header} header above every Received line records this as the address that connected. Nothing ` +
            `a sender writes can end up above the receiving system's own lines.`
          : `A ${record.header} header records this as the address that connected, but no Received line carries a ` +
            `public address to check it against, and where the header sits does not prove who wrote it.`,
        reasoning: [
          "No Received line records a public address, so the chain itself names nobody.",
          `The topmost ${record.header} header names ${record.ip.address} as the connecting address.`,
          aboveEverything
            ? "It sits above every Received line. Only the receiving system can write there."
            : "It does not sit above the Received lines, so a sender could have supplied it. Treat this as a lead.",
        ],
        alternatives: [],
      };
    }
  } else {
    const top = parsed[handoff];
    const topHop = hops[handoff];
    if (top === undefined || topHop?.from_ip === undefined) throw new Error("unreachable: a public hop has an address");
    const p = topHop.from_ip;
    const reasoning: string[] = [
      handoff === 0
        ? "The top Received line is written by the mail system the message ended up in. A sender cannot add lines above it."
        : `The top Received line is written by the mail system the message ended up in. The ${handoff === 1 ? "line" : `${handoff} lines`} ` +
          `above ${ordinal(handoff)} record${handoff === 1 ? "s" : ""} no public address: internal steps on the receiving side.`,
      `${ordinal(handoff)} is the first to record a public address: ${p} handed the message to ${topHop.by_host ?? "an unnamed server"}. ` +
        `That address was observed by the receiving side, not claimed by the sender.`,
    ];

    if (record && record.ip.address === p) {
      origin = {
        ip: p,
        basis: "receiver_spf_record",
        confidence: "high",
        explanation:
          `The receiving side recorded ${p} twice: in ${ordinal(handoff)}, as the address that connected, and in the ` +
          `topmost ${record.header} header. Receivers write both themselves, above anything the sender wrote.`,
        reasoning: [...reasoning, `The topmost ${record.header} header names the same address. Two records, one answer.`],
        alternatives: [],
      };
      boundary = handoff;
    } else if (record && record.pos < top.pos) {
      // Above the hand-off line, so the receiving side wrote it, and it names someone else.
      origin = {
        ip: record.ip.address,
        basis: "receiver_spf_record",
        confidence: "medium",
        explanation:
          `A ${record.header} header above ${ordinal(handoff)} names ${record.ip.address} as the connecting address. ` +
          `It sits where only the receiving side can write, so I believe it over ${p}, but the two should agree and do not.`,
        reasoning: [
          ...reasoning,
          `A ${record.header} header above that line names a different address, ${record.ip.address}. Its position means the receiving side wrote it.`,
          "The two disagree, which I cannot explain from the headers alone, so this is not a high-confidence answer.",
        ],
        alternatives: [{ ip: p, condition: `if the ${record.header} header describes an earlier or internal check, not the hand-off` }],
      };
      boundary = handoff;
    } else {
      // Is the hand-off line one of the receiver's own relays, with the real hand-off further down?
      const provider = STAMPING_RECEIVERS[registrable(hops[0]?.by_host) ?? ""];
      const edge = record ? parsed.findIndex((h) => h.hop.from_ip === record.ip.address) : -1;
      const edgeHop = hops[edge];
      const providerChain =
        provider !== undefined &&
        record !== undefined &&
        edge > handoff &&
        edgeHop !== undefined &&
        sameOrg(edgeHop.by_host, hops[0]?.by_host) &&
        // The stamp belongs to the line it sits directly above.
        record.pos < posOf(edge) &&
        record.pos > posOf(edge - 1) &&
        hops.slice(handoff, edge).every((h) => h.ip_scope !== "public" || (sameOrg(h.from_host, h.by_host) && sameOrg(h.by_host, hops[0]?.by_host)));

      if (providerChain && record && provider) {
        origin = {
          ip: record.ip.address,
          basis: "receiver_spf_record",
          confidence: "high",
          explanation:
            `The top Received line was written by ${provider}, which stamps the connecting address on all mail ` +
            `arriving from outside. The topmost ${record.header} header is that stamp, and it names ${record.ip.address}, ` +
            `the address in ${ordinal(edge)}. The lines above it are ${provider} moving the message between its own servers.`,
          reasoning: [
            reasoning[0] ?? "",
            `That line names a server at ${provider} (${hops[0]?.by_host ?? ""}). ${provider} relays mail internally over public addresses, so ${p} in ${ordinal(handoff)} is not the answer by itself.`,
            `${provider} stamps an SPF result with the connecting address on mail arriving from outside. A sender can forge such a header, but a forged one always sits below the real one.`,
            `The topmost ${record.header} header names ${record.ip.address}, and sits directly above ${ordinal(edge)}, which records the same address handing the message to ${edgeHop.by_host ?? "the edge"}.`,
          ],
          alternatives: [],
        };
        boundary = edge;
      } else {
        // Walk past a public hop only when the receiving server itself looked
        // up the connecting address and got a name in its own domain back.
        let at = handoff;
        let ranOut = false;
        for (;;) {
          const hop = hops[at];
          if (!hop || !sameOrg(hop.from_rdns, hop.by_host)) break;
          const next = nextPublic(at);
          if (next === undefined) {
            ranOut = true;
            break;
          }
          if (assumedFrom < 0) assumedFrom = at + 1;
          reasoning.push(
            `${ordinal(at)}: the receiving server looked up ${hop.from_ip ?? "the address"} and got ${hop.from_rdns ?? "a name"}, a name in its own ` +
              `domain. I take that hop as internal and keep reading. This is an assumption: reverse DNS is set by whoever runs the address.`,
          );
          at = next;
        }
        const chosen = hops[at];
        const ip = chosen?.from_ip ?? p;
        const assumed = at !== handoff;
        const agrees = record !== undefined && record.ip.address === ip;
        const alternatives: Origin["alternatives"] = [];

        // A name alone moves nothing, but it is worth saying what it would mean if true.
        const namedInternal = (index: number): boolean => {
          const hop = hops[index];
          return hop !== undefined && (sameOrg(hop.from_host, hop.by_host) || sameOrg(hop.from_rdns, hop.by_host));
        };
        if (chosen !== undefined && !ranOut && namedInternal(at)) {
          // Where the chain would lead if every name in it were true.
          let beyond = at;
          for (let next = nextPublic(beyond); namedInternal(beyond) && next !== undefined; next = nextPublic(beyond)) beyond = next;
          const other = hops[beyond]?.from_ip;
          if (beyond !== at && other !== undefined) {
            alternatives.push({
              ip: other,
              condition:
                `only if ${ip} is one of your own mail provider's servers. It introduced itself as ${chosen.from_host ?? "one"}, ` +
                `but that is a name it chose. Look ${ip} up before believing this`,
            });
          }
          reasoning.push(
            `${ordinal(at)}: ${ip} introduced itself as ${chosen.from_host ?? "a server"}, a name in the receiving server's own domain. Anyone can ` +
              `introduce themselves by any name, so I stop here. If ${ip} really is the receiving side's own relay, the hand-off is further down.`,
          );
        }
        if (ranOut) reasoning.push("Every public hop looks internal to one organisation. This is the last of them, which is a guess.");
        if (agrees && record) reasoning.push(`A ${record.header} header names the same address, which supports it.`);

        origin = {
          ip,
          basis: "received_chain",
          confidence: ranOut ? "low" : "medium",
          explanation: ranOut
            ? "Every public hop looks like a hand-off inside one organisation. This is the oldest public address " +
              "in the chain I have reason to believe, which is a guess."
            : assumed
              ? `Reading from the top, ${ordinal(at)} is the first where a public address outside the receiving ` +
                `organisation handed the message over (to ${chosen?.by_host ?? "an unnamed server"}). That rests on the ` +
                `hops above it being the receiver's own relays, which I judged from reverse DNS, not from proof.`
              : `Reading from the top, ${ordinal(at)} is the first where a public address handed the message to a ` +
                `server on the receiving side (${chosen?.by_host ?? "unnamed"}). The address was observed, not claimed. ` +
                `Without a matching SPF record from the receiver I cannot tell an outside sender from a forwarder ` +
                `or one of your own relays, so check whose address it is.`,
          reasoning,
          alternatives,
        };
        boundary = at;
      }
    }
  }

  // A client-address record under the hand-off that names somebody else. The
  // sender controls the text down there, and this is what pointing the finger
  // at a third party looks like.
  if (origin && boundary >= 0) {
    const found = origin;
    const stray = records.find((r) => r.pos > posOf(boundary) && r.ip.address !== found.ip);
    if (stray) {
      warnings.push(
        `A ${stray.header} header names ${stray.ip.address} as the sender, but it sits below the hand-off in ` +
          `${ordinal(boundary)}, which is where ${found.ip} comes from. Below the hand-off the sender controls the text. ` +
          `I did not use it. A message built to shift blame onto ${stray.ip.address} would look like this, and so would ` +
          `a message forwarded by a server that kept the original record.`,
      );
    }
  }

  // Which lines the receiving side wrote, which it probably wrote, and which are only claims.
  hops.forEach((hop, i) => {
    hop.trust = i > boundary ? "claimed" : assumedFrom >= 0 && i >= assumedFrom ? "assumed" : "receiver";
  });
  parsed.forEach((current, i) => {
    const older = parsed[i + 1];
    if (current.time !== null && older?.time != null) current.hop.delay_seconds = Math.round((current.time - older.time) / 1000);
  });

  if (hops.length === 0) {
    caveats.push("There are no Received headers. Either these are not full headers or they were stripped.");
  }
  if (hops.length > MAX_HOPS) {
    caveats.push(
      `There are ${hops.length} Received lines. Real mail rarely has more than a dozen. I read all of them and list the first ${MAX_HOPS}.`,
    );
  }
  if (origin) {
    if (boundary >= 0 && boundary < hops.length - 1) {
      caveats.push(
        `Received headers below number ${boundary} were written before the message reached the receiving ` +
          `system. A sender can fabricate them, and spammers do.`,
      );
    }
    caveats.push(
      "If the origin belongs to a large mail provider, the sender is one of its customers. Report to the provider " +
        "and include the full headers so they can find the account.",
    );
  }
  caveats.push("The From, Reply-To and Subject fields are whatever the sender typed. They identify nobody.");

  // The hand-off itself used the receiver's own name, and the receiver could not confirm it.
  const last = hops[boundary];
  if (last?.ip_scope === "public" && origin?.basis === "received_chain" && origin.ip === last.from_ip) {
    if (sameOrg(last.from_host, last.by_host) && !sameOrg(last.from_rdns, last.by_host)) {
      warnings.push(
        `${last.from_ip ?? "The sender"} introduced itself to ${last.by_host ?? "the receiving server"} as ${last.from_host ?? ""}, a name in the ` +
          `receiver's own domain. Nothing in the line confirms that name. Sending servers choose what they call ` +
          `themselves, and borrowing the receiver's name is a known way to look internal.`,
      );
    }
  }
  for (let i = 0; i < parsed.length - 1; i++) {
    const delay = hops[i]?.delay_seconds;
    if (delay !== undefined && delay < -600) {
      warnings.push(
        `${ordinal(i + 1)} is dated ${Math.round(-delay / 60)} minutes after the line above it, which should be the ` +
          `later of the two. Either a clock is wrong or the line was written by hand.`,
      );
    }
  }

  const dkimDomains = [
    ...new Set(
      headers
        .filter((h) => h.name === "dkim-signature")
        .map((h) => /(?:^|;)\s*d=([^;\s]{1,255})/i.exec(h.value.slice(0, 4_000))?.[1]?.toLowerCase())
        .filter((d): d is string => d !== undefined)
        .map((d) => visible(d, { maxLength: MAX_HOST })),
    ),
  ];

  // The topmost results header. Whether the receiver wrote it depends on where it is.
  const results = headers.find((h) => h.name === "authentication-results" || h.name === "arc-authentication-results");
  const authResults = results?.value ?? "";
  const verdict = (method: string): string | undefined =>
    new RegExp(`(?:^|[;\\s])${method}=([a-z]+)`, "i").exec(authResults)?.[1]?.toLowerCase();
  const property = (name: string): string | undefined => {
    const at = authResults.toLowerCase().indexOf(`${name}=`);
    if (at < 0) return undefined;
    const value = authResults.slice(at + name.length + 1, at + name.length + 1 + 320).split(/[\s;)]/, 1)[0];
    return value ? visible(value, { maxLength: 320 }) : undefined;
  };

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

  const authentication: HeaderAnalysis["authentication"] = defined(authEntries);
  if (results) {
    const boundaryPos = boundary >= 0 ? posOf(boundary) : -1;
    const nextReceivedPos = boundary >= 0 ? (parsed[boundary + 1]?.pos ?? Number.POSITIVE_INFINITY) : -1;
    const idPart = (results.name === "arc-authentication-results" ? authResults.replace(/^\s*i=\d+\s*;/, "") : authResults)
      .slice(0, 300)
      .split(";", 1)[0]
      ?.trim();
    const statedBy = idPart && !idPart.includes("=") && HOSTNAME.test(idPart.split(/\s/, 1)[0] ?? "") ? idPart.split(/\s/, 1)[0] : undefined;
    const position =
      boundaryPos < 0
        ? "unknown"
        : results.pos < boundaryPos
          ? "above_handoff"
          : results.pos < nextReceivedPos
            ? "at_handoff"
            : "below_handoff";
    // Directly under the hand-off line is where Gmail puts its results, and
    // also where a sender's first header lands. A client-address record in the
    // same stretch that matches what the server observed settles it.
    const corroborated =
      position === "at_handoff" &&
      origin !== null &&
      records.some((r) => r.pos > boundaryPos && r.pos < nextReceivedPos && r.ip.address === origin.ip);
    const trusted = position === "above_handoff" || corroborated;
    authentication.header = RECORD_HEADERS[results.name] ?? "Authentication-Results";
    if (statedBy) authentication.stated_by = statedBy.toLowerCase();
    authentication.position = position;
    authentication.written_by_receiver = trusted;
    authentication.note = trusted
      ? position === "above_handoff"
        ? "This header sits above the hand-off, where only the receiving side can write."
        : "This header sits directly below the hand-off line and agrees with the address the server observed there."
      : position === "below_handoff"
        ? "This header sits below the hand-off, among lines the sender supplied. The sender may have written it."
        : position === "at_handoff"
          ? "This header sits directly below the hand-off line. That is where some receivers put their results, and " +
            "also where the first header of the sender's own message lands. Nothing here settles which this is."
          : "I could not place this header relative to a hand-off, so I cannot say who wrote it.";
    const mailFrom = property("smtp.mailfrom");
    const headerFrom = property("header.from");
    const signedBy = property("header.d") ?? property("header.i");
    if (mailFrom) authentication.spf_checked = mailFrom;
    if (signedBy && signedBy.toLowerCase() !== "none") authentication.dkim_signed_by = signedBy;
    if (headerFrom) authentication.dmarc_from = headerFrom;
  }

  // What the visible sender fields say, set side by side. Facts, not verdicts.
  const from = addressIn(claimedEntries.from);
  const returnPath = addressIn(claimedEntries.return_path);
  if (from) {
    const reading = readHostname(from.domain);
    if (reading) warnings.push(...reading.warnings.map((w) => `From address: ${w}`));
    const shown = addressIn(from.display);
    if (shown && shown.domain !== from.domain) {
      warnings.push(
        `The From line displays the address ${shown.address} as a name, but the actual address is at ${from.domain}. ` +
          `Mail clients that show only the name will show the first one.`,
      );
    }
    const fromOrg = registrable(reading?.ascii ?? from.domain) ?? from.domain;
    if (returnPath && (registrable(returnPath.domain) ?? returnPath.domain) !== fromOrg) {
      warnings.push(
        `The From address is at ${from.domain}. The envelope sender (Return-Path) is at ${returnPath.domain}. ` +
          `Mailing services differ like this legitimately. So does forged mail. It is a fact to include, not a verdict.`,
      );
    }
    const signed = dkimDomains.filter((d) => (registrable(d) ?? d) !== fromOrg);
    if (dkimDomains.length > 0 && signed.length === dkimDomains.length) {
      warnings.push(
        `The DKIM signature is for ${dkimDomains.join(", ")}, not for the From domain ${from.domain}. A valid ` +
          `signature would vouch for the signer, not for the name in the From line.`,
      );
    }
  }
  for (const [label, name] of [
    ["The From line", "from"],
    ["The Subject line", "subject"],
    ["The Reply-To line", "reply-to"],
  ] as const) {
    const rawValue = headers.find((h) => h.name === name)?.value;
    const hidden = rawValue === undefined ? null : describeHidden(label, decodeWords(rawValue));
    if (hidden) warnings.push(hidden);
  }

  return {
    origin,
    hops: hops.slice(0, MAX_HOPS),
    claimed: { ...defined(claimedEntries), dkim_domains: dkimDomains },
    authentication,
    warnings: [...new Set(warnings)],
    caveats,
    next_step: origin
      ? `Call who_to_blame with "${origin.ip}" to find the network operator and its abuse contact.`
      : "Get the complete headers (including every Received line) and try again.",
  };
}
