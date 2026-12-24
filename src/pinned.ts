import { lookup as systemLookup, type LookupAddress } from "node:dns";
import { request } from "node:https";
import { isIP, type LookupFunction } from "node:net";
import { pipeline, Readable } from "node:stream";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";
import { LookupError } from "./errors.js";
import type { FetchLike } from "./http.js";
import { cidrContains, parseCidr, parseIp, specialPurpose, type ParsedIp } from "./ip.js";

/**
 * Checking a URL's hostname is not enough. A hostname that looks public can
 * resolve to 127.0.0.1 or to a cloud metadata address, and it can resolve
 * differently the second time it is asked (DNS rebinding). The only check that
 * holds is one made on the address the socket is about to connect to.
 *
 * So outbound requests go through node:https with a `lookup` function that
 * resolves the name once, throws away every address that is not public, and
 * hands the connection only what is left. There is no second resolution to race.
 */

type Resolve = (
  hostname: string,
  options: { all: true; family?: number | string | undefined; hints?: number | undefined },
  callback: (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void,
) => void;

const NAT64 = parseCidr("64:ff9b::/96");

/**
 * Why an address must not be connected to, or null if it is public.
 *
 * On an IPv6-only network with DNS64, every IPv4-only host resolves into
 * 64:ff9b::/96 with the real address in the low 32 bits. That is still a
 * connection to the embedded IPv4 address, so judge that one.
 */
export function whyNotPublic(ip: ParsedIp): string | null {
  if (ip.version === 6 && NAT64 && cidrContains(NAT64, ip)) {
    const embedded = parseIp(
      [24n, 16n, 8n, 0n].map((shift) => String((ip.value >> shift) & 0xffn)).join("."),
    );
    return embedded ? specialPurpose(embedded) : "not a valid address";
  }
  return specialPurpose(ip);
}

function blocked(hostname: string, address: string, why: string): LookupError {
  return new LookupError(
    "blocked_url",
    `Refusing to connect to ${hostname}: it resolves to ${address}, which is ${why}.`,
  );
}

/** A `lookup` for net/tls sockets that only ever yields public addresses. */
export function publicOnlyLookup(resolve: Resolve = systemLookup as Resolve): LookupFunction {
  return (hostname, options, callback) => {
    resolve(hostname, { family: options.family, hints: options.hints, all: true }, (err, addresses) => {
      if (err) {
        callback(err, []);
        return;
      }
      const allowed: LookupAddress[] = [];
      let refusal: LookupError | undefined;
      for (const candidate of addresses) {
        const ip = parseIp(candidate.address);
        const why = ip ? whyNotPublic(ip) : "not an address I can read";
        if (why === null) allowed.push(candidate);
        else refusal ??= blocked(hostname, candidate.address, why);
      }
      const first = allowed[0];
      if (!first) {
        callback(refusal ?? new LookupError("network_error", `${hostname} did not resolve to any address.`), []);
        return;
      }
      if (options.all) callback(null, allowed);
      else callback(null, first.address, first.family);
    });
  };
}

const NULL_BODY_STATUS = new Set([204, 205, 304]);

/**
 * The slice of fetch that HttpClient needs, over node:https so that the
 * connection can be pinned. GET only, redirects never followed (HttpClient
 * follows them by hand), and response bodies are decompressed here because
 * node:https does not do it.
 */
export function pinnedFetch(options: { lookup?: LookupFunction } = {}): FetchLike {
  const lookup = options.lookup ?? publicOnlyLookup();

  return (url, init) =>
    new Promise<Response>((resolve, reject) => {
      const target = new URL(url);
      if (target.protocol !== "https:") {
        reject(new LookupError("blocked_url", `Refusing to fetch ${target.origin}: not HTTPS.`, { url }));
        return;
      }
      // An IP literal never reaches `lookup`, so it gets the same check here.
      const literal = target.hostname.replace(/^\[|\]$/g, "");
      if (isIP(literal) !== 0) {
        const ip = parseIp(literal);
        const why = ip ? whyNotPublic(ip) : "not an address I can read";
        if (why !== null) {
          reject(blocked(literal, literal, why));
          return;
        }
      }

      const headers: Record<string, string> = {};
      new Headers(init.headers).forEach((value, name) => {
        headers[name] = value;
      });
      headers["accept-encoding"] = "gzip, deflate, br";

      const req = request(
        target,
        { method: "GET", headers, lookup, ...(init.signal ? { signal: init.signal } : {}) },
        (res) => {
          const status = res.statusCode ?? 0;
          const responseHeaders = new Headers();
          for (const [name, value] of Object.entries(res.headers)) {
            if (value === undefined) continue;
            responseHeaders.set(name, Array.isArray(value) ? value.join(", ") : value);
          }

          if (NULL_BODY_STATUS.has(status) || status < 200) {
            res.resume();
            resolve(new Response(null, { status: status < 200 ? 502 : status, headers: responseHeaders }));
            return;
          }

          const encoding = (res.headers["content-encoding"] ?? "").trim().toLowerCase();
          const decoder =
            encoding === "gzip" || encoding === "x-gzip"
              ? createGunzip()
              : encoding === "deflate"
                ? createInflate()
                : encoding === "br"
                  ? createBrotliDecompress()
                  : null;
          let body: Readable = res;
          if (decoder) {
            // pipeline destroys both ends when either fails, so a truncated or
            // corrupt body surfaces as a read error instead of a hang.
            body = pipeline(res, decoder, () => undefined);
            responseHeaders.delete("content-encoding");
            responseHeaders.delete("content-length");
          }
          resolve(new Response(Readable.toWeb(body) as ReadableStream<Uint8Array>, { status, headers: responseHeaders }));
        },
      );
      req.on("error", reject);
      req.end();
    });
}
