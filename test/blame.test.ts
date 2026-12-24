import { describe, expect, it } from "vitest";
import { whoToBlame } from "../src/blame.js";
import { DnsError, UserError } from "../src/errors.js";
import { renderFindings } from "../src/render.js";
import { FindingsSchema } from "../src/schema.js";
import { RECORDED, fixture, jsonResponse, neverAnswers, world, type FakeDnsData } from "./helpers.js";

// DNS answers are invented for the tests. The RDAP responses they lead to are recorded.
const NAMECHEAP_DNS: FakeDnsData = {
  a: { "namecheap.com": ["104.19.250.10"], "aspmx.l.google.com": ["8.8.8.8"] },
  mx: { "namecheap.com": [{ exchange: "aspmx.l.google.com", priority: 10 }] },
};

describe("who_to_blame: domains", () => {
  it("finds the host, the registrar and the mail operator, in that order", async () => {
    const { deps } = world({ dns: NAMECHEAP_DNS });
    const f = await whoToBlame("namecheap.com", deps);

    expect(FindingsSchema.safeParse(f).success).toBe(true);
    expect(f.query).toMatchObject({ input_kind: "domain", looked_up: "namecheap.com", registrable_domain: "namecheap.com" });
    expect(f.contacts.map((c) => [c.role, c.emails[0], c.confidence])).toEqual([
      ["hosting_network_abuse", "abuse@cloudflare.com", "medium"],
      ["registrar_abuse", "abuse@namecheap.com", "high"],
      ["mail_network_abuse", "network-abuse@google.com", "high"],
    ]);
    expect(f.retrieved_at).toBe("2026-12-24T12:00:00.000Z");
    expect(f.failed_lookups).toEqual([]);
  });

  it("attributes every fact to where it came from", async () => {
    const { deps } = world({ dns: NAMECHEAP_DNS });
    const f = await whoToBlame("namecheap.com", deps);

    expect(f.contacts[0]?.source).toBe("https://rdap.arin.net/registry/ip/104.19.250.10");
    expect(f.contacts[1]?.source).toBe("https://rdap.verisign.com/com/v1/domain/namecheap.com");
    expect(f.domain?.sources).toEqual([
      "https://rdap.verisign.com/com/v1/domain/namecheap.com",
      "https://rdap.namecheap.com/domain/NAMECHEAP.COM",
    ]);
    expect(f.addresses[0]).toMatchObject({
      address: "104.19.250.10",
      role: "web",
      network: { organization: "Cloudflare, Inc.", cidrs: ["104.16.0.0/12"] },
      asn: { number: 13335, announced_prefix: "104.19.240.0/20", source: expect.stringContaining("Team Cymru") as string },
    });
  });

  it("explains redaction and points at the channel that still works", async () => {
    const { deps } = world({ dns: NAMECHEAP_DNS });
    const f = await whoToBlame("namecheap.com", deps);

    expect(f.domain?.registrant).toMatchObject({ redacted: true });
    expect(f.domain?.redacted_fields).toContain("Registrant Name");
    expect(f.caveats.join("\n")).toMatch(/registrant's identity is redacted/);
    expect(f.caveats.join("\n")).toMatch(/registrar knows who its customer is/);
  });

  it("warns when the host is a reverse proxy rather than the origin", async () => {
    const { deps } = world({ dns: NAMECHEAP_DNS });
    const f = await whoToBlame("namecheap.com", deps);
    expect(f.contacts[0]?.confidence_note).toMatch(/Cloudflare is a reverse proxy/);
    expect(f.caveats.join("\n")).toMatch(/real host is hidden behind it/);
  });

  it("names the mail provider from the MX", async () => {
    const { deps } = world({ dns: NAMECHEAP_DNS });
    const f = await whoToBlame("namecheap.com", deps);
    expect(f.mail).toEqual({
      mx: [{ host: "aspmx.l.google.com", priority: 10 }],
      provider: "Google Workspace / Gmail",
      null_mx: false,
    });
    expect(f.addresses.at(-1)).toMatchObject({ role: "mail", hostname: "aspmx.l.google.com", address: "8.8.8.8" });
  });

  it("merges addresses that lead to the same abuse desk", async () => {
    const { deps } = world({
      dns: { a: { "namecheap.com": ["104.19.250.10"] }, aaaa: { "namecheap.com": ["2606:4700:4700::1111"] } },
    });
    const f = await whoToBlame("namecheap.com", deps);
    const hosting = f.contacts.filter((c) => c.role === "hosting_network_abuse");
    expect(hosting).toHaveLength(1);
    expect(hosting[0]?.report_here_for).toContain("104.19.250.10, 2606:4700:4700::1111");
    expect(f.addresses).toHaveLength(2);
  });

  it("takes an email address, looks up its domain, and says why that is weak evidence", async () => {
    const { deps } = world({ dns: NAMECHEAP_DNS });
    const f = await whoToBlame("billing@namecheap.com", deps);
    expect(f.query).toMatchObject({ input_kind: "email", looked_up: "namecheap.com" });
    expect(f.query.notes.join(" ")).toMatch(/trivially forged/);
    expect(f.contacts).toHaveLength(3);
  });

  it("takes a URL, resolves the full host, and asks the registry about the registrable domain", async () => {
    const { deps, fetch, dns } = world({ dns: { a: { "login.namecheap.com": ["104.19.250.10"] } } });
    const f = await whoToBlame("hxxps://login.namecheap[.]com/reset?id=1", deps);
    expect(f.query).toMatchObject({ input_kind: "url", looked_up: "login.namecheap.com", registrable_domain: "namecheap.com" });
    expect(dns.queries).toContain("A login.namecheap.com");
    expect(fetch.calls).toContain("https://rdap.verisign.com/com/v1/domain/namecheap.com");
    expect(f.contacts.map((c) => c.role)).toEqual(["hosting_network_abuse", "registrar_abuse"]);
  });

  it("downgrades the registrar for customer names on a hosting platform", async () => {
    const { deps } = world({ dns: { a: { "totally-a-bank.pages.dev": ["104.19.250.10"] } } });
    const f = await whoToBlame("totally-a-bank.pages.dev", deps);
    const registrar = f.contacts.find((c) => c.role === "registrar_abuse");
    expect(registrar).toMatchObject({ confidence: "low" });
    expect(registrar?.confidence_note).toMatch(/No registrar will suspend a platform's domain/);
    expect(f.contacts[0]?.role).toBe("hosting_network_abuse");
  });

  it("reports an unregistered domain as a finding, not a crash", async () => {
    const { deps } = world();
    const f = await whoToBlame("definitely-not-registered-blame-test.com", deps);
    expect(f.contacts).toEqual([]);
    expect(f.domain).toBeNull();
    expect(f.failed_lookups).toEqual([
      {
        step: "RDAP lookup for definitely-not-registered-blame-test.com",
        reason:
          "The .com registry has no record of definitely-not-registered-blame-test.com. It is not registered, or was deleted recently.",
      },
    ]);
    expect(f.caveats.join(" ")).toMatch(/does not currently resolve/);
    expect(renderFindings(f)).toMatch(/No abuse contact found/);
  });

  it("is honest about TLDs with no RDAP service, and still finds the host", async () => {
    const { deps, fetch } = world({ dns: { a: { "denic.de": ["193.0.6.139"] } } });
    const f = await whoToBlame("denic.de", deps);
    expect(f.domain).toBeNull();
    expect(f.failed_lookups[0]?.reason).toMatch(/\.de registry does not publish an RDAP service/);
    expect(f.failed_lookups[0]?.reason).toContain("https://www.iana.org/domains/root/db/de.html");
    expect(f.contacts.map((c) => c.emails[0])).toEqual(["abuse@ripe.net"]);
    expect(fetch.calls.some((u) => u.includes("/domain/"))).toBe(false);
  });

  it("returns what it has when one registry times out", async () => {
    const { deps } = world({
      dns: NAMECHEAP_DNS,
      http: { timeoutMs: 10, maxRetries: 1 },
      routes: {
        ...RECORDED,
        "https://rdap.arin.net/registry/ip/104.19.250.10": neverAnswers,
      },
    });
    const f = await whoToBlame("namecheap.com", deps);
    expect(f.failed_lookups).toContainEqual({
      step: "RDAP lookup for 104.19.250.10",
      reason: "rdap.arin.net did not answer in time.",
    });
    expect(f.addresses[0]).toMatchObject({ address: "104.19.250.10", network: null, asn: { number: 13335 } });
    expect(f.contacts.map((c) => c.role)).toEqual(["registrar_abuse", "mail_network_abuse"]);
  });

  it("treats a flaky registrar RDAP server as non-fatal", async () => {
    const { deps } = world({
      dns: NAMECHEAP_DNS,
      routes: { ...RECORDED, "https://rdap.namecheap.com/domain/NAMECHEAP.COM": () => jsonResponse({}, 500) },
    });
    const f = await whoToBlame("namecheap.com", deps);
    expect(f.contacts.find((c) => c.role === "registrar_abuse")?.emails).toEqual(["abuse@namecheap.com"]);
    expect(f.domain?.registrant).toBeNull();
    expect(f.failed_lookups[0]?.step).toBe("Registrar RDAP lookup for namecheap.com");
    expect(f.caveats.join(" ")).toMatch(/No registrant details were returned/);
  });

  it("skips private addresses that leak out of split-horizon DNS", async () => {
    const { deps, fetch } = world({ dns: { a: { "namecheap.com": ["10.1.2.3", "104.19.250.10"] } } });
    const f = await whoToBlame("namecheap.com", deps);
    expect(f.addresses.map((a) => a.address)).toEqual(["104.19.250.10"]);
    expect(f.caveats.join(" ")).toMatch(/resolves to 10\.1\.2\.3, which is a private address/);
    expect(fetch.calls.some((u) => u.includes("10.1.2.3"))).toBe(false);
  });

  it("recognises a null MX", async () => {
    const { deps } = world({ dns: { mx: { "example.com": [{ exchange: "", priority: 0 }] } } });
    const f = await whoToBlame("example.com", deps);
    expect(f.mail).toEqual({ mx: [], null_mx: true });
    expect(renderFindings(f)).toMatch(/declares that it accepts no mail/);
  });

  it("notes a registrar with no published abuse contact", async () => {
    const { deps } = world();
    const f = await whoToBlame("example.com", deps);
    expect(f.domain?.registrar).toBe("RESERVED-Internet Assigned Numbers Authority");
    expect(f.contacts).toEqual([]);
    expect(f.caveats.join(" ")).toMatch(/publishes no abuse contact for it/);
  });

  it("caps how many addresses it looks up", async () => {
    const { deps, fetch } = world({
      dns: { a: { "namecheap.com": ["104.19.250.10", "8.8.8.8", "1.1.1.1", "193.0.6.139"] } },
    });
    const f = await whoToBlame("namecheap.com", deps);
    expect(f.addresses).toHaveLength(2);
    expect(f.caveats.join(" ")).toMatch(/has 4 addresses\. I looked up 2/);
    expect(fetch.calls.filter((u) => u.includes("/ip/"))).toHaveLength(2);
  });
});

describe("who_to_blame: addresses", () => {
  it("IPv4: network owner, ASN and abuse contact", async () => {
    const { deps, fetch } = world();
    const f = await whoToBlame("8.8.8.8", deps);
    expect(FindingsSchema.safeParse(f).success).toBe(true);
    expect(f.domain).toBeNull();
    expect(f.mail).toBeNull();
    expect(f.contacts).toEqual([
      expect.objectContaining({
        role: "network_abuse",
        organization: "Google LLC",
        emails: ["network-abuse@google.com"],
        confidence: "high",
        source: "https://rdap.arin.net/registry/ip/8.8.8.8",
      }),
    ]);
    expect(f.addresses[0]).toMatchObject({
      role: "queried",
      network: { handle: "NET-8-8-8-0-2", range: "8.8.8.0 - 8.8.8.255" },
      asn: { number: 15169, name: "GOOGLE - Google LLC, US" },
    });
    expect(f.caveats.join(" ")).toMatch(/identifies a network, not a person/);
    expect(fetch.calls).toEqual(["https://data.iana.org/rdap/ipv4.json", "https://rdap.arin.net/registry/ip/8.8.8.8"]);
  });

  it("IPv6", async () => {
    const { deps } = world();
    const f = await whoToBlame("2606:4700:4700:0:0:0:0:1111", deps);
    expect(f.query.looked_up).toBe("2606:4700:4700::1111");
    expect(f.contacts[0]).toMatchObject({ organization: "Cloudflare, Inc.", emails: ["abuse@cloudflare.com"] });
    expect(f.addresses[0]?.asn).toMatchObject({ number: 13335, announced_prefix: "2606:4700:4700::/48" });
    expect(f.addresses[0]?.network?.registry_remarks[0]).toMatch(/cloudflare\.com\/abuse/);
  });

  it("surfaces abuse instructions that operators leave in registry remarks", async () => {
    const { deps } = world();
    const f = await whoToBlame("1.1.1.1", deps);
    expect(f.contacts[0]?.emails).toEqual(["helpdesk@apnic.net"]);
    expect(f.addresses[0]?.network?.registry_remarks).toEqual([
      "All Cloudflare abuse reporting can be done via resolver-abuse@cloudflare.com",
    ]);
    expect(renderFindings(f)).toContain("Registry remark: All Cloudflare abuse reporting");
  });

  it("falls back to a technical contact, at low confidence, when there is no abuse contact", async () => {
    const { deps } = world();
    const f = await whoToBlame("196.216.2.1", deps);
    expect(f.contacts[0]).toMatchObject({ confidence: "low", emails: ["sysadmin@afrinic.net"] });
    expect(f.contacts[0]?.confidence_note).toMatch(/no abuse contact\. This is the technical contact/);
  });

  // Registry records list people as well as desks. The tool is for finding
  // desks. Derived from the recorded AFRINIC response, with invented names.
  it("does not pass on a named individual's contact details", async () => {
    const recordedAfrinic = fixture("ip-196.216.2.1.afrinic");
    const person = (roles: string[], email: string) => ({
      objectClassName: "entity",
      handle: "PERSON-TEST",
      roles,
      vcardArray: [
        "vcard",
        [
          ["version", {}, "text", "4.0"],
          ["kind", {}, "text", "individual"],
          ["fn", {}, "text", "Alex Example"],
          ["email", {}, "text", email],
          ["tel", { type: ["voice"] }, "text", "+230 555 0100"],
        ],
      ],
    });
    const onlyPeople = { ...recordedAfrinic, entities: [person(["technical"], "alex.example@afrinic.net"), person(["administrative"], "a.example@afrinic.net")] };
    const { deps } = world({ routes: { ...RECORDED, "https://rdap.afrinic.net/rdap/ip/196.216.2.1": onlyPeople } });
    const f = await whoToBlame("196.216.2.1", deps);
    expect(f.contacts).toEqual([]);
    expect(f.caveats.join(" ")).toMatch(/only contacts it lists are named individuals, and I do not pass on personal contact details/);
    const everything = JSON.stringify(f) + renderFindings(f);
    expect(everything).not.toMatch(/Alex Example|alex\.example@|a\.example@|555 0100/);

    // An abuse contact filed under a person keeps its mailbox and loses the phone number.
    const personalAbuse = { ...recordedAfrinic, entities: [person(["abuse"], "abuse@afrinic.net")] };
    const second = world({ routes: { ...RECORDED, "https://rdap.afrinic.net/rdap/ip/196.216.2.1": personalAbuse } });
    const g = await whoToBlame("196.216.2.1", second.deps);
    expect(g.contacts[0]).toMatchObject({ emails: ["abuse@afrinic.net"], phones: [], confidence: "high" });
    expect(JSON.stringify(g)).not.toMatch(/Alex Example|555 0100/);
  });

  it("keeps a role mailbox the registry mislabelled as an individual, without its phone number", async () => {
    const { deps } = world();
    const f = await whoToBlame("196.216.2.1", deps);
    // AFRINIC files "Infrastructure Team" under kind individual.
    expect(f.contacts[0]).toMatchObject({ emails: ["sysadmin@afrinic.net"], phones: [], confidence: "low" });
  });

  it("does not repeat the name of a registrant who looks like a private person", async () => {
    const registry = fixture("domain-example.com");
    const withPerson = {
      ...registry,
      entities: [
        ...(registry["entities"] as unknown[]),
        {
          objectClassName: "entity",
          roles: ["registrant"],
          vcardArray: ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Alex Example"], ["email", {}, "text", "alex@example.org"]]],
        },
      ],
    };
    const { deps } = world({ routes: { ...RECORDED, "https://rdap.verisign.com/com/v1/domain/example.com": withPerson } });
    const f = await whoToBlame("example.com", deps);
    expect(f.domain?.registrant).toEqual({ redacted: false, individual: true });
    expect(f.caveats.join(" ")).toMatch(/usually means a private person\. The name is in the public record and I do not repeat it/);
    expect(renderFindings(f)).toContain("Registrant: a private individual (name not repeated here)");
    expect(JSON.stringify(f) + renderFindings(f)).not.toMatch(/Alex Example|alex@example\.org/);
  });

  it("warns that DNS can point a name at somebody else's address", async () => {
    const { deps } = world({ dns: { a: { "example.com": ["8.8.8.8"] } } });
    const f = await whoToBlame("example.com", deps);
    expect(f.caveats.join(" ")).toMatch(/DNS records are set by whoever controls example\.com\. They can point a name at an address whose operator has never heard of it/);
  });

  it("says so when the registry publishes no contact at all", async () => {
    // Derived from the recorded ARIN response by deleting its entities.
    const bare = { ...fixture("ip-8.8.8.8.arin"), entities: [] };
    const { deps } = world({ routes: { ...RECORDED, "https://rdap.arin.net/registry/ip/8.8.8.8": bare } });
    const f = await whoToBlame("8.8.8.8", deps);
    expect(f.contacts).toEqual([]);
    expect(f.caveats.join(" ")).toMatch(/publishes no contact email at all.*whois\.arin\.net/);
  });

  it("reports an RDAP 404 for an address", async () => {
    const { deps } = world();
    const f = await whoToBlame("9.9.9.9", deps);
    expect(f.contacts).toEqual([]);
    expect(f.failed_lookups).toContainEqual({
      step: "RDAP lookup for 9.9.9.9",
      reason: "rdap.arin.net has no record for this query (HTTP 404).",
    });
  });

  it("keeps the registry answer when the ASN lookup fails", async () => {
    const { deps } = world();
    deps.dns.resolveTxt = () => Promise.reject(new DnsError("ETIMEOUT"));
    const f = await whoToBlame("8.8.8.8", deps);
    expect(f.contacts[0]?.emails).toEqual(["network-abuse@google.com"]);
    expect(f.addresses[0]?.asn).toBeNull();
    expect(f.failed_lookups).toEqual([{ step: "ASN lookup for 8.8.8.8", reason: "DNS lookup failed (ETIMEOUT)" }]);
  });

  it("uses rdap.org when the IANA bootstrap is down", async () => {
    const { deps, fetch } = world({
      routes: {
        "https://data.iana.org/rdap/ipv4.json": () => jsonResponse({}, 503),
        "https://rdap.org/ip/8.8.8.8": () =>
          new Response(null, { status: 302, headers: { location: "https://rdap.arin.net/registry/ip/8.8.8.8" } }),
        "https://rdap.arin.net/registry/ip/8.8.8.8": fixture("ip-8.8.8.8.arin"),
      },
    });
    const f = await whoToBlame("8.8.8.8", deps);
    expect(f.contacts[0]?.source).toBe("https://rdap.arin.net/registry/ip/8.8.8.8");
    expect(fetch.calls).toContain("https://rdap.org/ip/8.8.8.8");
  });

  it("refuses private and reserved addresses before making any request", async () => {
    const { deps, fetch, dns } = world();
    await expect(whoToBlame("192.168.1.10", deps)).rejects.toThrow(UserError);
    await expect(whoToBlame("192.168.1.10", deps)).rejects.toThrow(/private address \(RFC 1918\).*no one to report it to/s);
    expect(fetch.calls).toEqual([]);
    expect(dns.queries).toEqual([]);
  });
});

describe("renderFindings", () => {
  it("leads with who to contact and ends by saying what it did not do", async () => {
    const { deps } = world({ dns: NAMECHEAP_DNS });
    const text = renderFindings(await whoToBlame("namecheap.com", deps));
    const lines = text.split("\n");
    expect(lines[0]).toBe("Who to blame for namecheap.com");
    expect(text).toContain("1. Hosting network: Cloudflare, Inc. <abuse@cloudflare.com, +1-650-319-8930>");
    expect(text).toContain("2. Registrar: NameCheap, Inc. <abuse@namecheap.com, +1.6613102107>");
    expect(text).toContain('Registrant: redacted, listed as "Privacy service provided by WITHHELD FOR PRIVACY LLC"');
    expect(text).toContain("ASN: AS13335 CLOUDFLARENET - Cloudflare, Inc., US, announces 104.19.240.0/20");
    expect(lines.at(-1)).toBe("Retrieved 2026-12-24T12:00:00.000Z. Registration data only. Nothing was sent to the target.");
  });
});
