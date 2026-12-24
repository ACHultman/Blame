import { describe, expect, it } from "vitest";
import { NOW, hostileRdap, recordedFetch, unreadable } from "../recorded.js";
import { bundle, headerCases, headerFixture } from "./load.js";

const { Engine, looksLikeHeaders } = bundle;
const engineWith = (overrides: Parameters<typeof recordedFetch>[0] = {}) => {
  const fetch = recordedFetch(overrides);
  return { engine: new Engine({ fetch, now: () => NOW, minGapMs: 0 }), fetch };
};
const hostsOf = (urls: string[]) => [...new Set(urls.map((url) => new URL(url).host))].sort();

describe("the plan", () => {
  it("names the registry and the resolver for an address, and makes no request to do it", async () => {
    const { engine, fetch } = engineWith();
    const plan = await engine.plan("1.1.1.1", "cloudflare");
    expect(plan).toMatchObject({ kind: "lookup", hosts: [{ host: "rdap.apnic.net" }, { host: "cloudflare-dns.com" }] });
    expect(fetch.calls).toEqual([]);
  });

  it("names the resolver the visitor chose", async () => {
    const { engine } = engineWith();
    const plan = await engine.plan("8.8.8.8", "google");
    expect(plan).toMatchObject({ kind: "lookup", hosts: [{ host: "rdap.arin.net" }, { host: "dns.google" }] });
  });

  it("with DNS off, names only the registry and says what is lost", async () => {
    const { engine } = engineWith();
    const ip = await engine.plan("8.8.8.8", "off");
    expect(ip).toMatchObject({ kind: "lookup", hosts: [{ host: "rdap.arin.net" }] });
    const domain = await engine.plan("example.com", "off");
    expect(domain).toMatchObject({ kind: "lookup", hosts: [{ host: "rdap.verisign.com" }], conditional: null });
    if (domain.kind === "lookup") expect(domain.skipped.join(" ")).toMatch(/DNS is off, so I will not resolve example\.com/);
  });

  it("for a domain, names the registry, the resolver, and the regional registries it may go on to", async () => {
    const { engine } = engineWith();
    const plan = await engine.plan("https://example.com/a?b=c", "cloudflare");
    expect(plan).toMatchObject({
      kind: "lookup",
      hosts: [{ host: "rdap.verisign.com" }, { host: "cloudflare-dns.com" }],
      conditional: { hosts: ["rdap.afrinic.net", "rdap.apnic.net", "rdap.arin.net", "rdap.db.ripe.net", "rdap.lacnic.net"] },
    });
  });

  it("says before the lookup when a registry does not talk to browsers", async () => {
    const { engine } = engineWith();
    const plan = await engine.plan("example.tz", "cloudflare");
    expect(plan.kind).toBe("lookup");
    if (plan.kind !== "lookup") return;
    expect(plan.hosts.map((h) => h.host)).toEqual(["cloudflare-dns.com"]);
    expect(plan.skipped.join(" ")).toMatch(/rdap\.tznic\.or\.tz did not allow requests from web pages/);
  });

  it("reads headers as headers and plans no requests at all", async () => {
    const { engine } = engineWith();
    for (const { file } of headerCases) expect(await engine.plan(headerFixture(file), "cloudflare")).toMatchObject({ kind: "headers" });
  });

  it("tells one thing to look up from a block of headers", () => {
    for (const single of ["1.1.1.1", "example.com", "https://example.com/x", "abuse@example.com", "2606:4700:4700::1111", "http://[2606:4700::1]:8080/", "hxxp://example[.]com/"]) {
      expect(looksLikeHeaders(single), single).toBe(false);
    }
    expect(looksLikeHeaders("Received: from a by b; Mon, 1 Dec 2026 10:00:00 +0000")).toBe(true);
    expect(looksLikeHeaders("From: a@example.com\nSubject: hi")).toBe(true);
  });

  it("rejects what is not an address, domain or URL, without asking anyone", async () => {
    const { engine, fetch } = engineWith();
    for (const junk of ["not a thing", "127.0.0.1", "localhost", "<script>alert(1)</script>"]) {
      const plan = await engine.plan(junk, "cloudflare");
      expect(["invalid", "lookup"], junk).toContain(plan.kind);
    }
    expect((await engine.plan("   ", "cloudflare")).kind).toBe("empty");
    expect(fetch.calls).toEqual([]);
  });
});

describe("a lookup", () => {
  it.each(["1.1.1.1", "8.8.8.8", "example.com", "pages.dev", "193.0.6.139"])("%s contacts only hosts the plan announced", async (target) => {
    const { engine, fetch } = engineWith();
    const plan = await engine.plan(target, "cloudflare");
    if (plan.kind !== "lookup") throw new Error("expected a lookup");
    const result = await engine.lookup(plan, "cloudflare");
    const announced = new Set([...plan.hosts.map((h) => h.host), ...(plan.conditional?.hosts ?? [])]);
    expect(hostsOf(fetch.calls).filter((host) => !announced.has(host))).toEqual([]);
    // The log shown to the visitor is the complete list of what was fetched.
    expect(result.requests.map((r) => r.url)).toEqual(fetch.calls);
    expect(fetch.calls.some((url) => url.includes("data.iana.org"))).toBe(false);
  });

  it("sends nothing between lookups", async () => {
    const { engine, fetch } = engineWith();
    const plan = await engine.plan("8.8.8.8", "cloudflare");
    await engine.lookup(plan, "cloudflare");
    const before = fetch.calls.length;
    await engine.plan("example.com", "cloudflare");
    engine.headers(headerFixture("exchange-online-genuine.txt"));
    expect(fetch.calls.length).toBe(before);
  });

  it("answers a repeat from this visit's memory", async () => {
    const { engine, fetch } = engineWith();
    const plan = await engine.plan("8.8.8.8", "cloudflare");
    const first = await engine.lookup(plan, "cloudflare");
    const again = await engine.lookup(plan, "cloudflare");
    expect(first.requests.length).toBeGreaterThan(0);
    expect(again.requests).toEqual([]);
    expect(again.findings.contacts).toEqual(first.findings.contacts);
    expect(fetch.calls.length).toBe(first.requests.length);
  });

  it("with DNS off, asks the registry and no resolver", async () => {
    const { engine, fetch } = engineWith();
    const plan = await engine.plan("8.8.8.8", "off");
    const result = await engine.lookup(plan, "off");
    expect(hostsOf(fetch.calls)).toEqual(["rdap.arin.net"]);
    expect(result.findings.contacts[0]?.emails).toEqual(["network-abuse@google.com"]);
    expect(result.findings.failed_lookups.map((f) => f.reason).join(" ")).toMatch(/DNS lookups are turned off/);
    expect(result.browserLimited).toBe(true);
  });

  it("reports a registry the browser could not read, without retrying it", async () => {
    const { engine, fetch } = engineWith({ "https://rdap.verisign.com/com/v1/domain/example.com": unreadable });
    const plan = await engine.plan("example.com", "cloudflare");
    const result = await engine.lookup(plan, "cloudflare");
    expect(fetch.calls.filter((url) => url.includes("verisign"))).toHaveLength(1);
    expect(result.findings.failed_lookups.map((f) => f.reason).join(" ")).toMatch(/rdap\.verisign\.com gave this page no readable answer/);
    expect(result.browserLimited).toBe(true);
    expect(result.requests.find((r) => r.host === "rdap.verisign.com")?.outcome).toBe("no readable answer");
    // The hosting network was still found.
    expect(result.findings.contacts.map((c) => c.role)).toContain("hosting_network_abuse");
  });

  it("does not follow a registry record's link to a host it never announced", async () => {
    const { engine, fetch } = engineWith({ "https://rdap.arin.net/registry/ip/8.8.8.8": hostileRdap("rdap-script-injection") });
    const plan = await engine.plan("8.8.8.8", "cloudflare");
    const result = await engine.lookup(plan, "cloudflare");
    expect(hostsOf(fetch.calls)).toEqual(["cloudflare-dns.com", "rdap.arin.net"]);
    expect(result.findings.contacts.flatMap((c) => c.emails)).toEqual(["abuse@example.net"]);
  });

  it("refuses a second lookup while one is running", async () => {
    const { engine } = engineWith();
    const plan = await engine.plan("8.8.8.8", "cloudflare");
    const first = engine.lookup(plan, "cloudflare");
    await expect(engine.lookup(plan, "cloudflare")).rejects.toThrow(/already running/);
    await first;
  });
});

describe("headers", () => {
  it.each(headerCases)("$file: no requests, and the innocent address is not named as the origin", ({ file, origin, innocent, confidence }) => {
    const { engine, fetch } = engineWith();
    const analysis = engine.headers(headerFixture(file));
    expect(fetch.calls).toEqual([]);
    expect(analysis.origin?.ip ?? null).toBe(origin);
    if (innocent) expect(analysis.origin?.ip).not.toBe(innocent);
    if (confidence) expect(analysis.origin?.confidence).toBe(confidence);
  });

  it("a spam report from forged headers is addressed to the network that was observed, not the one that was framed", async () => {
    const { engine, fetch } = engineWith();
    const raw = headerFixture("forged-spf-below-handoff.txt");
    const { report } = await engine.draft({ target: "1.1.1.1", incident_type: "spam", summary: "Unsolicited bulk mail.", evidence: { email_headers: raw } }, "cloudflare");
    expect(report.to).toEqual(["network-abuse@google.com"]);
    expect(fetch.calls.some((url) => url.includes("apnic"))).toBe(false);
    expect(report.warnings.join(" ")).toMatch(/medium confidence/);
  });
});
