import { describe, expect, it } from "vitest";
import { parseIp } from "../src/ip.js";
import { parseDomain, parseNetwork } from "../src/rdap/parse.js";
import { fixture, jsonResponse, world, RECORDED } from "./helpers.js";

const ip = (text: string) => {
  const parsed = parseIp(text);
  if (!parsed) throw new Error(text);
  return parsed;
};

describe("Bootstrap", () => {
  it("maps TLDs to their registry's RDAP server", async () => {
    const { deps } = world();
    expect(await deps.bootstrap.forDomain("example.com")).toEqual({
      base: "https://rdap.verisign.com/com/v1/",
      via: "iana-bootstrap",
    });
    expect((await deps.bootstrap.forDomain("pages.dev")).base).toBe("https://pubapi.registry.google/rdap/");
  });

  it("says so when IANA lists no RDAP server for a TLD", async () => {
    const { deps } = world();
    expect(await deps.bootstrap.forDomain("denic.de")).toEqual({ base: null, via: "iana-bootstrap" });
  });

  it("maps addresses to the right regional registry", async () => {
    const { deps } = world();
    expect((await deps.bootstrap.forIp(ip("1.1.1.1"))).base).toBe("https://rdap.apnic.net/");
    expect((await deps.bootstrap.forIp(ip("8.8.8.8"))).base).toBe("https://rdap.arin.net/registry/");
    expect((await deps.bootstrap.forIp(ip("193.0.6.139"))).base).toBe("https://rdap.db.ripe.net/");
    expect((await deps.bootstrap.forIp(ip("196.216.2.1"))).base).toBe("https://rdap.afrinic.net/rdap/");
    expect((await deps.bootstrap.forIp(ip("200.160.2.3"))).base).toBe("https://rdap.lacnic.net/rdap/");
    expect((await deps.bootstrap.forIp(ip("2606:4700:4700::1111"))).base).toBe("https://rdap.arin.net/registry/");
    expect((await deps.bootstrap.forIp(ip("2a00:1450:4001::1"))).base).toBe("https://rdap.db.ripe.net/");
  });

  it("fetches each bootstrap file once", async () => {
    const { deps, fetch } = world();
    await deps.bootstrap.forDomain("a.com");
    await deps.bootstrap.forDomain("b.org");
    await deps.bootstrap.forIp(ip("8.8.8.8"));
    await deps.bootstrap.forIp(ip("8.8.4.4"));
    expect(fetch.calls).toEqual(["https://data.iana.org/rdap/dns.json", "https://data.iana.org/rdap/ipv4.json"]);
  });

  it("falls back to rdap.org when IANA is unreachable", async () => {
    const { deps } = world({
      routes: { ...RECORDED, "https://data.iana.org/rdap/dns.json": () => jsonResponse({}, 503) },
    });
    expect(await deps.bootstrap.forDomain("example.com")).toEqual({ base: "https://rdap.org/", via: "rdap.org-fallback" });
  });
});

describe("parseDomain", () => {
  it("reads a thin registry record: registrar, abuse contact, link to the registrar", () => {
    const d = parseDomain(fixture("domain-namecheap.com.registry"));
    expect(d).toMatchObject({
      name: "namecheap.com",
      registered: "2000-08-11T16:15:25Z",
      registrar: {
        name: "NameCheap, Inc.",
        ianaId: "1068",
        abuse: { emails: ["abuse@namecheap.com"], phones: ["+1.6613102107"] },
      },
      registrarRdapUrl: "https://rdap.namecheap.com/domain/NAMECHEAP.COM",
    });
    expect(d.registrant).toBeUndefined();
    expect(d.nameservers.length).toBeGreaterThan(0);
  });

  it("recognises a privacy service as redaction", () => {
    const d = parseDomain(fixture("domain-namecheap.com.registrar"));
    expect(d.registrant).toMatchObject({ redacted: true, organization: expect.stringMatching(/WITHHELD FOR PRIVACY/) as string });
    expect(d.redactedFields).toContain("Registrant Name");
  });

  it("copes with empty abuse vCards", () => {
    // example.com's registrar is IANA itself, with blank email and phone.
    const d = parseDomain(fixture("domain-example.com"));
    expect(d.registrar).toEqual({ name: "RESERVED-Internet Assigned Numbers Authority", ianaId: "376" });
  });

  it("recognises REDACTED placeholders", () => {
    const registry = parseDomain(fixture("domain-pages.dev.registry"));
    expect(registry.registrant).toBeUndefined();
    expect(registry.registrar?.abuse?.emails).toEqual(["registrar-abuse@cloudflare.com"]);
    const registrar = parseDomain(fixture("domain-pages.dev.registrar"));
    expect(registrar.registrant).toMatchObject({ name: "DATA REDACTED", redacted: true });
  });

  it("survives garbage", () => {
    expect(parseDomain({})).toMatchObject({ name: "", status: [], nameservers: [], redactedFields: [] });
    expect(parseDomain({ entities: "no", events: [null, 4], links: {}, nameservers: [{}] }).nameservers).toEqual([]);
    expect(
      parseDomain({ entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["email"], ["fn", {}, "text", 7], "x"]] }] })
        .registrar,
    ).toEqual({});
  });
});

describe("parseNetwork", () => {
  it("ARIN: abuse contact nested under the organisation", () => {
    const n = parseNetwork(fixture("ip-8.8.8.8.arin"));
    expect(n).toMatchObject({
      handle: "NET-8-8-8-0-2",
      name: "GOGL",
      organization: "Google LLC",
      cidrs: ["8.8.8.0/24"],
    });
    expect(n.abuseContacts[0]).toMatchObject({ emails: ["network-abuse@google.com"], roles: ["abuse"] });
  });

  it("APNIC: abuse contact at the top level, instructions hidden in remarks", () => {
    const n = parseNetwork(fixture("ip-1.1.1.1.apnic"));
    expect(n).toMatchObject({ name: "APNIC-LABS", country: "AU", cidrs: ["1.1.1.0/24"] });
    expect(n.abuseContacts[0]?.emails).toEqual(["helpdesk@apnic.net"]);
    expect(n.abuseRemarks).toEqual(["All Cloudflare abuse reporting can be done via resolver-abuse@cloudflare.com"]);
  });

  it("RIPE: abuse role alongside many others", () => {
    const n = parseNetwork(fixture("ip-193.0.6.139.ripe"));
    expect(n.cidrs).toEqual(["193.0.0.0/21"]);
    expect(n.abuseContacts.map((c) => c.emails)).toEqual([["abuse@ripe.net"]]);
  });

  it("AFRINIC: no abuse role at all, so other contacts are kept as a fallback", () => {
    const n = parseNetwork(fixture("ip-196.216.2.1.afrinic"));
    expect(n.abuseContacts).toEqual([]);
    expect(n.otherContacts.map((c) => c.emails[0])).toContain("sysadmin@afrinic.net");
    expect(n.otherContacts[0]?.phones[0]).not.toMatch(/^tel:/);
  });

  it("IPv6 and ARIN's origin AS extension", () => {
    const n = parseNetwork(fixture("ip-2606-4700-4700--1111.arin"));
    expect(n.cidrs).toEqual(["2606:4700::/32"]);
    expect(n.organization).toBe("Cloudflare, Inc.");
    expect(n.abuseContacts).toHaveLength(1);
    expect(parseNetwork({ arin_originas0_originautnums: ["AS13335", 13335], nicbr_autnum: 22548 }).originAsns).toEqual([
      13335, 22548,
    ]);
  });

  it("survives garbage", () => {
    expect(parseNetwork({})).toEqual({ cidrs: [], abuseContacts: [], otherContacts: [], abuseRemarks: [], originAsns: [] });
    expect(parseNetwork({ cidr0_cidrs: [{ v4prefix: "1.2.3.0" }, 5], entities: [{ roles: "abuse" }] }).cidrs).toEqual([]);
  });
});
