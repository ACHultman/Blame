import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { lookupAsn } from "../src/asn.js";
import { DOH_RESOLVERS, dohDns, noDns, type DohResolver } from "../src/doh.js";
import { DnsError } from "../src/errors.js";
import { parseIp } from "../src/ip.js";

// Answers recorded from both resolvers on 2026-12-24, as they came back.
function recorded(resolver: DohResolver, extra: Record<string, Response | (() => Response)> = {}) {
  const calls: string[] = [];
  const fetch = async (url: string, init: RequestInit): Promise<Response> => {
    calls.push(url);
    expect(new Headers(init.headers).get("accept")).toBe("application/dns-json");
    const override = extra[url];
    if (override) return typeof override === "function" ? override() : override.clone();
    const { searchParams } = new URL(url);
    const file = `./fixtures/doh/${resolver.id}.${searchParams.get("name") ?? ""}.${searchParams.get("type") ?? ""}.json`;
    try {
      return new Response(readFileSync(new URL(file, import.meta.url), "utf8"));
    } catch {
      throw new Error(`no recorded answer for ${url}`);
    }
  };
  return { dns: dohDns(resolver, { fetch }), calls };
}

describe.each(DOH_RESOLVERS)("DNS over HTTPS through $label", (resolver) => {
  it("reads A, AAAA and MX answers", async () => {
    const { dns, calls } = recorded(resolver);
    const v4 = await dns.resolve4("example.com");
    expect(v4.length).toBeGreaterThan(0);
    for (const a of v4) expect(parseIp(a)?.version).toBe(4);
    for (const a of await dns.resolve6("example.com")) expect(parseIp(a)?.version).toBe(6);
    // example.com publishes a null MX: one record, priority 0, pointing at the root.
    expect(await dns.resolveMx("example.com")).toEqual([{ exchange: "", priority: 0 }]);
    const gmail = await dns.resolveMx("gmail.com");
    expect(gmail.length).toBeGreaterThan(1);
    expect(gmail.every((r) => /\.google\.com$/.test(r.exchange) && Number.isInteger(r.priority))).toBe(true);
    expect(calls.every((url) => new URL(url).host === resolver.host)).toBe(true);
  });

  it("follows a CNAME to the addresses and drops the CNAME itself", async () => {
    const { dns } = recorded(resolver);
    const addresses = await dns.resolve4("www.github.com");
    expect(addresses.length).toBeGreaterThan(0);
    expect(addresses.every((a) => parseIp(a) !== null)).toBe(true);
  });

  it("gives the same TXT text whether or not the resolver quotes it", async () => {
    const { dns } = recorded(resolver);
    expect(await dns.resolveTxt("8.8.8.8.origin.asn.cymru.com")).toEqual(["15169 | 8.8.8.0/24 | US | arin | 2023-12-28"]);
    expect(await lookupAsn(parseIp("8.8.8.8")!, dns)).toMatchObject({ number: 15169, prefix: "8.8.8.0/24", name: "GOOGLE - Google LLC, US" });
  });

  it("treats a name that does not exist as an empty answer", async () => {
    const { dns } = recorded(resolver);
    expect(await dns.resolve4("nonexistent-name-for-a-test.example.com")).toEqual([]);
  });

  it("asks each question once in five minutes", async () => {
    const { dns, calls } = recorded(resolver);
    await Promise.all([dns.resolve4("example.com"), dns.resolve4("example.com"), dns.resolve4("EXAMPLE.com")]);
    await dns.resolve4("example.com");
    expect(calls).toHaveLength(1);
  });

  it("names the resolver and a code when it fails, and does not remember the failure", async () => {
    const url = `${resolver.endpoint}?name=example.com&type=A`;
    let attempts = 0;
    const { dns } = recorded(resolver, {
      [url]: () => (attempts++ === 0 ? new Response("{}", { status: 503 }) : new Response('{"Status":2}')),
    });
    const first = await dns.resolve4("example.com").catch((e: unknown) => e);
    expect(first).toBeInstanceOf(DnsError);
    expect((first as DnsError).message).toBe(`DNS lookup through ${resolver.host} failed (HTTP503).`);
    await expect(dns.resolve4("example.com")).rejects.toThrow(/failed \(SERVFAIL\)/);
    expect(attempts).toBe(2);
  });

  it("does not trust the resolver's answer to be well formed", async () => {
    const base = `${resolver.endpoint}?name=`;
    const { dns } = recorded(resolver, {
      [`${base}a.example.org&type=A`]: new Response(
        JSON.stringify({
          Status: 0,
          Answer: [
            { type: 1, data: "<script>alert(1)</script>" },
            { type: 1, data: "999.1.1.1" },
            { type: 1, data: 42 },
            null,
            { type: 1, data: "9.9.9.9" },
          ],
        }),
      ),
      [`${base}b.example.org&type=MX`]: new Response(
        JSON.stringify({ Status: 0, Answer: [{ type: 15, data: "10 <img src=x>." }, { type: 15, data: "x mail.example.org." }, { type: 15, data: "5 mail.example.org." }] }),
      ),
      [`${base}c.example.org&type=A`]: new Response("not json"),
      [`${base}d.example.org&type=A`]: new Response(JSON.stringify({ Status: 0, Answer: "x".repeat(70_000) })),
      [`${base}e.example.org&type=A`]: new Response("[]"),
    });
    expect(await dns.resolve4("a.example.org")).toEqual(["9.9.9.9"]);
    expect(await dns.resolveMx("b.example.org")).toEqual([{ exchange: "mail.example.org", priority: 5 }]);
    await expect(dns.resolve4("c.example.org")).rejects.toThrow(/EBADRESP/);
    await expect(dns.resolve4("d.example.org")).rejects.toThrow(/ETOOBIG/);
    await expect(dns.resolve4("e.example.org")).rejects.toThrow(/EBADRESP/);
  });

  it("refuses to send something that is not a hostname", async () => {
    const { dns, calls } = recorded(resolver);
    await expect(dns.resolve4("exa mple.com&type=ANY")).rejects.toThrow(/EBADNAME/);
    await expect(dns.resolve4("x".repeat(300))).rejects.toThrow(/EBADNAME/);
    expect(calls).toEqual([]);
  });
});

describe("DNS turned off", () => {
  it("fails every question with a sentence, and asks nobody", async () => {
    const dns = noDns();
    const asks = [() => dns.resolve4("example.com"), () => dns.resolve6("example.com"), () => dns.resolveMx("example.com"), () => dns.resolveTxt("example.com")];
    for (const ask of asks) {
      const err = await ask().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(DnsError);
      expect((err as DnsError).message).toBe("DNS lookups are turned off, so this step was skipped.");
    }
  });
});
