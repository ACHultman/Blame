import { describe, expect, it } from "vitest";
import { UserError } from "../src/errors.js";
import { normalizeTarget } from "../src/input.js";

describe("normalizeTarget", () => {
  it("takes a bare domain", () => {
    expect(normalizeTarget("Example.COM")).toMatchObject({
      inputKind: "domain",
      kind: "domain",
      host: "example.com",
      registrableDomain: "example.com",
    });
  });

  it("finds the registrable domain under a multi-label suffix", () => {
    expect(normalizeTarget("mail.shop.example.co.uk")).toMatchObject({
      host: "mail.shop.example.co.uk",
      registrableDomain: "example.co.uk",
    });
  });

  it("strips a URL down to its host", () => {
    const t = normalizeTarget("https://user:pw@login.example.com:8443/reset?token=abc#frag");
    expect(t).toMatchObject({ inputKind: "url", kind: "domain", host: "login.example.com", registrableDomain: "example.com" });
  });

  it("treats host:port/path without a scheme as a URL", () => {
    expect(normalizeTarget("example.com:8080/x")).toMatchObject({ inputKind: "url", host: "example.com" });
  });

  it("takes the domain of an email address and warns that From is forgeable", () => {
    const t = normalizeTarget("ceo@example.com");
    expect(t).toMatchObject({ inputKind: "email", kind: "domain", host: "example.com" });
    expect(t.notes.join(" ")).toMatch(/trivially forged/);
    expect(t.notes.join(" ")).toMatch(/parse_email_headers/);
  });

  it("handles mailto: and angle brackets", () => {
    expect(normalizeTarget("<mailto:ceo@example.com?subject=hi>")).toMatchObject({ inputKind: "email", host: "example.com" });
  });

  it("converts IDNs to punycode and flags the lookalike risk", () => {
    const t = normalizeTarget("https://münchen.example.com/");
    expect(t.host).toBe("xn--mnchen-3ya.example.com");
    expect(t.unicodeHost).toBe("münchen.example.com");
    expect(t.notes.join(" ")).toMatch(/Lookalike/);
  });

  it("accepts punycode directly and shows the unicode form", () => {
    const t = normalizeTarget("xn--80ak6aa92e.com");
    expect(t.host).toBe("xn--80ak6aa92e.com");
    expect(t.unicodeHost).toBe("аррӏе.com");
  });

  it("refangs defanged indicators but keeps the original as the input", () => {
    const t = normalizeTarget("hxxps://evil[.]example[.]com/login");
    expect(t).toMatchObject({ inputKind: "url", host: "evil.example.com" });
    expect(t.input).toBe("hxxps://evil[.]example[.]com/login");
    expect(t.notes.join(" ")).toMatch(/defanged/);
    expect(normalizeTarget("user[@]example(dot)com")).toMatchObject({ inputKind: "email", host: "example.com" });
    expect(normalizeTarget("8.8.8[.]8")).toMatchObject({ kind: "ip", ip: { address: "8.8.8.8" } });
  });

  it("notes customer names under a platform's suffix", () => {
    const t = normalizeTarget("totally-a-bank.pages.dev");
    expect(t).toMatchObject({ registrableDomain: "pages.dev", hostingSuffix: "pages.dev" });
    expect(t.notes.join(" ")).toMatch(/customer name under pages\.dev/);
    expect(normalizeTarget("pages.dev").hostingSuffix).toBeUndefined();
  });

  it("takes IPv4, IPv6, bracketed IPv6, and IPs inside URLs", () => {
    expect(normalizeTarget("8.8.8.8")).toMatchObject({ inputKind: "ip", kind: "ip", ip: { address: "8.8.8.8" } });
    expect(normalizeTarget("2606:4700:4700:0:0:0:0:1111")).toMatchObject({ kind: "ip", ip: { address: "2606:4700:4700::1111" } });
    expect(normalizeTarget("[2606:4700:4700::1111]")).toMatchObject({ kind: "ip", ip: { version: 6 } });
    expect(normalizeTarget("http://[2606:4700:4700::1111]:8080/x")).toMatchObject({ inputKind: "url", kind: "ip" });
    expect(normalizeTarget("http://8.8.8.8/admin")).toMatchObject({ inputKind: "url", kind: "ip", ip: { address: "8.8.8.8" } });
    expect(normalizeTarget("8.8.8.8:443")).toMatchObject({ kind: "ip", ip: { address: "8.8.8.8" } });
  });

  it.each([
    ["10.0.0.1", /private address \(RFC 1918\)/],
    ["192.168.1.1", /private address/],
    ["127.0.0.1", /loopback/],
    ["169.254.169.254", /link-local/],
    ["100.64.1.1", /carrier-grade NAT/],
    ["192.0.2.1", /documentation/],
    ["::1", /loopback/],
    ["fe80::1", /link-local/],
    ["fd00::1", /unique local/],
    ["http://192.168.0.1/admin", /private address/],
    ["::ffff:10.0.0.1", /private address/],
  ])("rejects %s with an explanation", (input, pattern) => {
    expect(() => normalizeTarget(input)).toThrow(UserError);
    expect(() => normalizeTarget(input)).toThrow(pattern);
    expect(() => normalizeTarget(input)).toThrow(/no one to report it to/);
  });

  it("is not fooled by obfuscated spellings of private addresses", () => {
    // The tricks people use to sneak 127.0.0.1 past a naive filter.
    for (const sneaky of ["http://2130706433/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "127.1"]) {
      expect(() => normalizeTarget(sneaky), sneaky).toThrow(/loopback/);
    }
    expect(() => normalizeTarget("http://0xa.0.0.1/")).toThrow(/private/);
  });

  it.each([
    ["localhost", /not a name on the public internet/],
    ["printer.local", /not a name on the public internet/],
    ["db.internal", /not a name on the public internet/],
    ["intranet", /not a name on the public internet/],
    ["foo.example", /not a name on the public internet/],
    ["co.uk", /public suffix/],
    ["com", /not a name on the public internet/],
    ["foo.notarealtld", /top-level domain/],
    ["", /Give me a domain/],
    ["   ", /Give me a domain/],
    ["two words.com", /whitespace/],
    ["http://", /could not find/],
    ["fe80::1%eth0", /zone identifier/],
    ["a".repeat(3000), /characters long/],
  ])("rejects %j", (input, pattern) => {
    expect(() => normalizeTarget(input)).toThrow(UserError);
    expect(() => normalizeTarget(input)).toThrow(pattern);
  });
});
