import type { LookupAddress } from "node:dns";
import { createServer, type Server } from "node:net";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { LookupError } from "../src/errors.js";
import { HttpClient } from "../src/http.js";
import { parseIp } from "../src/ip.js";
import { pinnedFetch, publicOnlyLookup, whyNotPublic } from "../src/pinned.js";

// No real DNS here. Every lookup is answered from a table, so the tests can
// say "this public-looking name resolves to loopback" and see what happens.
function resolver(table: Record<string, LookupAddress[]>) {
  const asked: string[] = [];
  const resolve = (
    hostname: string,
    _options: unknown,
    callback: (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void,
  ) => {
    asked.push(hostname);
    const answer = table[hostname];
    if (answer) callback(null, answer);
    else callback(Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: "ENOTFOUND" }), []);
  };
  return { resolve, asked };
}

function look(
  table: Record<string, LookupAddress[]>,
  hostname: string,
  all: boolean,
): Promise<{ err: Error | null; result: unknown }> {
  return new Promise((done) => {
    publicOnlyLookup(resolver(table).resolve)(hostname, { all }, (err, address, family) => {
      done({ err, result: all ? address : { address, family } });
    });
  });
}

const V4 = (address: string): LookupAddress => ({ address, family: 4 });
const V6 = (address: string): LookupAddress => ({ address, family: 6 });

describe("publicOnlyLookup", () => {
  it("passes public addresses through, in both callback shapes", async () => {
    const table = { "rdap.example.net": [V4("193.0.6.139"), V6("2606:4700:4700::1111")] };
    expect(await look(table, "rdap.example.net", true)).toEqual({ err: null, result: table["rdap.example.net"] });
    expect(await look(table, "rdap.example.net", false)).toEqual({
      err: null,
      result: { address: "193.0.6.139", family: 4 },
    });
  });

  it.each([
    ["loopback", V4("127.0.0.1"), /127\.0\.0\.1, which is a loopback address/],
    ["cloud metadata", V4("169.254.169.254"), /a link-local address/],
    ["RFC 1918", V4("10.1.2.3"), /a private address/],
    ["IPv6 loopback", V6("::1"), /the loopback address/],
    ["IPv4-mapped loopback", V6("::ffff:127.0.0.1"), /a loopback address/],
    ["unique local", V6("fd00::1"), /unique local/],
    ["NAT64 wrapping a private address", V6("64:ff9b::a00:1"), /a private address/],
    ["the unspecified address", V4("0.0.0.0"), /this network/],
  ])("refuses a name that resolves to %s", async (_label, address, why) => {
    const { err, result } = await look({ "rebind.example.net": [address] }, "rebind.example.net", true);
    expect(err).toBeInstanceOf(LookupError);
    expect(err).toMatchObject({ kind: "blocked_url", retryable: false });
    expect(err?.message).toMatch(/^Refusing to connect to rebind\.example\.net: it resolves to /);
    expect(err?.message).toMatch(why);
    expect(result).toEqual([]);
  });

  it("keeps only the public answers when a name resolves to both kinds", async () => {
    const { err, result } = await look(
      { "mixed.example.net": [V4("127.0.0.1"), V4("193.0.6.139"), V6("fe80::1")] },
      "mixed.example.net",
      true,
    );
    expect(err).toBeNull();
    expect(result).toEqual([V4("193.0.6.139")]);
  });

  it("accepts a DNS64 address that wraps a public IPv4 address", async () => {
    // 64:ff9b::c100:68b is 193.0.6.139 as seen from an IPv6-only network.
    const { err, result } = await look({ "v6only.example.net": [V6("64:ff9b::c100:68b")] }, "v6only.example.net", true);
    expect(err).toBeNull();
    expect(result).toEqual([V6("64:ff9b::c100:68b")]);
  });

  it("passes resolver failures through untouched", async () => {
    const { err } = await look({}, "nowhere.example.net", true);
    expect(err).toMatchObject({ code: "ENOTFOUND" });
  });
});

describe("whyNotPublic", () => {
  it("judges a NAT64 address by the IPv4 address inside it", () => {
    expect(whyNotPublic(parseIp("64:ff9b::c100:68b")!)).toBeNull();
    expect(whyNotPublic(parseIp("64:ff9b::7f00:1")!)).toMatch(/loopback/);
    expect(whyNotPublic(parseIp("8.8.8.8")!)).toBeNull();
  });
});

describe("pinnedFetch", () => {
  let server: Server | undefined;
  afterEach(async () => {
    await new Promise<void>((done) => {
      if (server) server.close(() => { done(); });
      else done();
    });
    server = undefined;
  });

  /** Something listening on loopback that counts who connects and hangs up on them. */
  async function listener(): Promise<{ port: number; connections: () => number }> {
    let connections = 0;
    server = createServer((socket) => {
      connections++;
      socket.destroy();
    });
    await new Promise<void>((done) => server?.listen(0, "127.0.0.1", done));
    return { port: (server.address() as AddressInfo).port, connections: () => connections };
  }

  it("never opens a socket to a public-looking name that resolves to loopback", async () => {
    const local = await listener();
    const dns = resolver({ "rdap.rebind.example.net": [V4("127.0.0.1")] });
    const fetch = pinnedFetch({ lookup: publicOnlyLookup(dns.resolve) });

    const url = `https://rdap.rebind.example.net:${local.port}/domain/a.com`;
    await expect(fetch(url, {})).rejects.toMatchObject({
      kind: "blocked_url",
      message: "Refusing to connect to rdap.rebind.example.net: it resolves to 127.0.0.1, which is a loopback address, in 127.0.0.0/8.",
    });
    expect(dns.asked).toEqual(["rdap.rebind.example.net"]);
    expect(local.connections()).toBe(0);
  });

  it("would have connected without the check (so the test above means something)", async () => {
    const local = await listener();
    const unchecked = pinnedFetch({
      lookup: (_hostname, options, callback) => {
        if (options.all) callback(null, [V4("127.0.0.1")]);
        else callback(null, "127.0.0.1", 4);
      },
    });
    // The listener is not a TLS server, so the handshake fails. It still got the connection.
    await expect(unchecked(`https://rdap.rebind.example.net:${local.port}/x`, {})).rejects.toThrow();
    expect(local.connections()).toBe(1);
  });

  it("is refused by HttpClient as a blocked URL, without retries", async () => {
    const local = await listener();
    const dns = resolver({ "rdap.rebind.example.net": [V4("127.0.0.1")] });
    const sleeps: number[] = [];
    const http = new HttpClient({
      fetch: pinnedFetch({ lookup: publicOnlyLookup(dns.resolve) }),
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      minGapMs: 0,
    });
    await expect(http.getJson(`https://rdap.rebind.example.net:${local.port}/domain/a.com`)).rejects.toMatchObject({
      kind: "blocked_url",
    });
    expect(dns.asked).toHaveLength(1);
    expect(sleeps).toEqual([]);
    expect(local.connections()).toBe(0);
  });

  it("refuses IP literals and plain HTTP on its own, whatever the caller checked", async () => {
    const fetch = pinnedFetch({ lookup: publicOnlyLookup(resolver({}).resolve) });
    await expect(fetch("https://127.0.0.1/x", {})).rejects.toMatchObject({ kind: "blocked_url" });
    await expect(fetch("https://[::1]/x", {})).rejects.toMatchObject({ kind: "blocked_url" });
    await expect(fetch("http://rdap.example.net/x", {})).rejects.toMatchObject({ kind: "blocked_url" });
  });
});
