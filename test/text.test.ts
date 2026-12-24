import { domainToUnicode } from "node:url";
import { describe, expect, it } from "vitest";
import { decodePunycode, hostToUnicode } from "../src/punycode.js";
import { describeHidden, latinSkeleton, readHostname, scriptsIn, visible } from "../src/text.js";

describe("punycode", () => {
  // Node has this built in and a browser does not. The two must agree, or the
  // web app and the server describe the same name differently.
  it.each([
    "example.com",
    "xn--mnchen-3ya.de",
    "xn--pypl-53dc.com",
    "xn--80ak6aa92e.com",
    "xn--fsqu00a.xn--0zwm56d",
    "mail.xn--bcher-kva.example",
    "xn--mgbh0fb.xn--kgbechtv",
    "xn--nxasmq6b.example",
    "xn--i-7iq.ws",
  ])("decodes %s the way Node does", (host) => {
    expect(hostToUnicode(host)).toBe(domainToUnicode(host));
  });

  it("leaves a label alone when it is not valid Punycode", () => {
    expect(decodePunycode("!!!")).toBeNull();
    expect(decodePunycode("a-999999999999999999")).toBeNull();
    expect(hostToUnicode("xn--!!!.example")).toBe("xn--!!!.example");
    expect(hostToUnicode("xn--.example")).toBe("xn--.example");
  });

  it("is not slow on a long hostile label", () => {
    const started = performance.now();
    hostToUnicode(`xn--${"a".repeat(60)}-${"9".repeat(180)}.example`);
    expect(performance.now() - started).toBeLessThan(200);
  });
});

describe("making hostile text visible", () => {
  it("shows bidirectional, zero-width and control characters as code points", () => {
    expect(visible("invoice\u202Efdp.exe")).toBe("invoice[U+202E]fdp.exe");
    expect(visible("pay\u200Bpal")).toBe("pay[U+200B]pal");
    expect(visible("a\u0000b\u001Bc")).toBe("a[U+0000]b[U+001B]c");
    expect(visible("pay\u200Dpal")).toBe("pay[U+200D]pal");
    expect(visible("tag\u{E0041}")).toBe("tag[U+E0041]");
  });

  it("leaves ordinary text, emoji and joined scripts alone", () => {
    expect(visible("café ⚠️ 👨‍👩‍👧 日本語")).toBe("café ⚠️ 👨‍👩‍👧 日本語");
    expect(visible("می‌خواهم")).toBe("می‌خواهم");
    expect(describeHidden("The Subject line", "Family 👨‍👩‍👧 photos")).toBeNull();
  });

  it("flattens line breaks unless asked to keep them", () => {
    expect(visible("a\nb")).toBe("a[U+000A]b");
    expect(visible("a\nb\tc\u202E", { multiline: true })).toBe("a\nb\tc[U+202E]");
  });

  it("cuts long values and says so", () => {
    expect(visible("x".repeat(50), { maxLength: 10 })).toBe(`${"x".repeat(10)} [cut: 40 more characters]`);
  });

  it("names what is hidden", () => {
    expect(describeHidden("The Subject line", "a\u202Eb")).toMatch(/bidirectional control characters/);
    expect(describeHidden("The Subject line", "plain")).toBeNull();
  });
});

describe("reading a hostname someone else wrote", () => {
  it("says nothing about a plain name", () => {
    expect(readHostname("Mail.Example.COM.")).toEqual({ ascii: "mail.example.com", unicode: "mail.example.com", warnings: [] });
  });

  it("flags a mixed-script lookalike and says what it reads as", () => {
    const r = readHostname("p\u0430yp\u0430l.com");
    expect(r?.ascii).toBe("xn--pypl-53dc.com");
    expect(r?.warnings.join("\n")).toMatch(/mixes Latin letters with Cyrillic ones/);
    expect(r?.warnings.join("\n")).toMatch(/reads like paypal\.com, which is a different name/);
  });

  it("does not call an ordinary internationalized name a lookalike", () => {
    const r = readHostname("münchen.de");
    expect(r?.ascii).toBe("xn--mnchen-3ya.de");
    expect(r?.warnings).toHaveLength(1);
    expect(r?.warnings[0]).toMatch(/internationalized name/);
    expect(r?.warnings[0]).toMatch(/reads like munchen\.de/);
    expect(readHostname("例え.jp")?.warnings.join("\n")).not.toMatch(/mixes|reads like/);
  });

  it("refuses what is not a hostname", () => {
    expect(readHostname("")).toBeNull();
    expect(readHostname("a b")).toBeNull();
    expect(readHostname("x".repeat(300))).toBeNull();
  });

  it("knows its scripts and its lookalikes", () => {
    expect(scriptsIn("pаy")).toEqual(["Latin", "Cyrillic"]);
    expect(latinSkeleton("аррӏе")).toBe("apple");
    expect(latinSkeleton("gοοgle")).toBe("google");
  });
});
