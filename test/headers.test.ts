import { describe, expect, it } from "vitest";
import { UserError } from "../src/errors.js";
import { analyzeHeaders } from "../src/headers.js";
import { renderHeaderAnalysis } from "../src/render.js";
import { HeaderAnalysisSchema } from "../src/schema.js";
import { PHISH_VIA_GMAIL, VIA_OUTLOOK_NO_SPF } from "./samples.js";

describe("parse_email_headers", () => {
  it("trusts the receiver's SPF record over everything else", () => {
    const a = analyzeHeaders(PHISH_VIA_GMAIL);
    expect(HeaderAnalysisSchema.safeParse(a).success).toBe(true);
    expect(a.origin).toMatchObject({ ip: "8.8.8.8", basis: "receiver_spf_record", confidence: "high" });
    expect(a.next_step).toBe('Call who_to_blame with "8.8.8.8" to find the network operator and its abuse contact.');
  });

  it("lists hops newest first, distinguishing observed IPs from claimed names", () => {
    const a = analyzeHeaders(PHISH_VIA_GMAIL);
    expect(a.hops).toHaveLength(4);
    expect(a.hops[0]).toMatchObject({ index: 0, ip_scope: "none" });
    expect(a.hops[1]).toMatchObject({
      from_host: "mail.bulk-sender.example",
      from_ip: "8.8.8.8",
      by_host: "mx.google.com",
      ip_scope: "public",
      timestamp: "2026-12-01T14:14:08.000Z",
    });
    expect(a.hops[2]).toMatchObject({ from_ip: "127.0.0.1", ip_scope: "private" });
    // The forged hop claims to be paypal.com. It is listed, and not believed.
    expect(a.hops[3]).toMatchObject({ from_host: "secure.paypal.com", from_ip: "1.1.1.1" });
    expect(a.origin?.ip).not.toBe("1.1.1.1");
    expect(a.caveats.join(" ")).toMatch(/below number 1 .* A sender can fabricate them/);
  });

  it("reports what the message claims, decoded, and what the receiver concluded", () => {
    const a = analyzeHeaders(PHISH_VIA_GMAIL);
    expect(a.claimed).toEqual({
      from: '"PayPal Security" <service@paypal.com>',
      return_path: "<billing@paypa1-secure.com>",
      reply_to: "recovery-desk@proton.example",
      subject: "Your account is limited ⚠",
      date: "Tue, 1 Dec 2026 14:14:00 +0000",
      message_id: "<20261201141400.4ABCD1234@mail.bulk-sender.example>",
      dkim_domains: ["paypa1-secure.com"],
    });
    expect(a.authentication).toMatchObject({ spf: "softfail", dkim: "fail", dmarc: "fail" });
  });

  it("ignores anything after the blank line that ends the headers", () => {
    const a = analyzeHeaders(PHISH_VIA_GMAIL);
    expect(a.hops.some((h) => h.from_ip === "9.9.9.9")).toBe(false);
  });

  // 0.1.x walked past this hop because its HELO name was in the receiver's
  // domain, and named 8.8.8.8 with medium confidence. A HELO name is whatever
  // the connecting server types. Real Exchange Online mail carries a stamp
  // that settles it (see the forgery tests); without one, the observed address stays.
  it("does not move past an observed public address because of a HELO name", () => {
    const a = analyzeHeaders(VIA_OUTLOOK_NO_SPF);
    expect(a.hops.map((h) => h.ip_scope)).toEqual(["public", "public", "public", "private"]);
    expect(a.origin).toMatchObject({ ip: "2603:10a6:10:1a::20", basis: "received_chain", confidence: "medium" });
    expect(a.origin?.alternatives.map((o) => o.ip)).toEqual(["8.8.8.8"]);
    expect(a.origin?.alternatives[0]?.condition).toMatch(/only if 2603:10a6:10:1a::20 is one of your own/);
    expect(a.hops.map((h) => h.trust)).toEqual(["receiver", "claimed", "claimed", "claimed"]);
  });

  it("handles CRLF line endings and IPv6 literals", () => {
    const raw =
      "Received: from mx.sender.example (mx.sender.example [IPv6:2606:4700:4700::1111])\r\n" +
      "\tby mx.receiver.example with ESMTPS; Thu, 3 Dec 2026 10:00:00 +0000\r\n" +
      "Subject: =?utf-8?Q?caf=C3=A9_invoice?=\r\n";
    const a = analyzeHeaders(raw);
    expect(a.origin).toMatchObject({ ip: "2606:4700:4700::1111", confidence: "medium" });
    expect(a.claimed.subject).toBe("café invoice");
  });

  it("admits when it cannot tell", () => {
    const a = analyzeHeaders("From: a@example.com\nSubject: hi\nReceived: from laptop ([192.168.0.2]) by relay.lan; Thu, 3 Dec 2026 10:00:00 +0000\n");
    expect(a.origin).toBeNull();
    expect(a.next_step).toMatch(/complete headers/);
    expect(renderHeaderAnalysis(a)).toMatch(/could not determine a public sending address/);

    const none = analyzeHeaders("From: a@example.com\nSubject: hi\n");
    expect(none.hops).toEqual([]);
    expect(none.caveats.join(" ")).toMatch(/no Received headers/);
  });

  it("rejects input that is not headers, or is absurdly large", () => {
    expect(() => analyzeHeaders("hey can you look at this email for me")).toThrow(UserError);
    expect(() => analyzeHeaders("hey can you look at this email for me")).toThrow(/Show original/);
    expect(() => analyzeHeaders(`Subject: x\n${"X-Pad: y\n".repeat(40_000)}`)).toThrow(/256 KB/);
  });

  it("finds addresses in the forms mail servers write them", () => {
    const origin = (received: string) => analyzeHeaders(`Received: ${received}\n`).hops[0]?.from_ip;
    expect(origin("from a.example ([8.8.8.8]) by b.example; Tue, 1 Dec 2026 14:14:01 +0000")).toBe("8.8.8.8");
    expect(origin("from a.example (a.example [IPv6:2606:4700:4700::1111]) by b.example")).toBe("2606:4700:4700::1111");
    expect(origin("from a.example (8.8.8.8:52311) by b.example")).toBe("8.8.8.8");
    expect(origin("from a.example (helo=x) (8.8.8.8.) by b.example")).toBe("8.8.8.8");
    expect(origin("from a.example (2603:10a6:10:1a::20) by b.example")).toBe("2603:10a6:10:1a::20");
    expect(origin("from a.example (no address here) by b.example")).toBeUndefined();
  });

  it("reads a date with a trailing comment", () => {
    const hop = analyzeHeaders("Received: from a ([8.8.8.8]) by b; Tue, 01 Dec 2026 06:14:08 -0800 (PST)\n").hops[0];
    expect(hop?.timestamp).toBe("2026-12-01T14:14:08.000Z");
  });

  // A sender controls every byte below the hand-off. Before 0.1.0 each of these
  // took minutes at this size (quadratic regex backtracking) and blocked the
  // whole server. They now take milliseconds; the limit is generous for slow CI.
  it.each([
    ["a run of hex digits after from", (n: number) => `from ${"a".repeat(n)} by x; Tue, 1 Dec 2026 14:14:01 +0000`],
    ["a run of hex digits in a comment", (n: number) => `from h (${"a".repeat(n)}) by x`],
    ["a run of digits in a comment", (n: number) => `from h (${"1".repeat(n)}) by x`],
    ["unclosed parentheses after from", (n: number) => `from h ${"(".repeat(n)} by x`],
    ["unclosed parentheses in the date", (n: number) => `from h by x; ${"(".repeat(n)}`],
  ])("stays linear on %s", (_label, build) => {
    const started = performance.now();
    const a = analyzeHeaders(`Received: ${build(200_000)}\n`);
    expect(performance.now() - started).toBeLessThan(2_000);
    expect(a.hops).toHaveLength(1);
    expect(a.origin).toBeNull();
  });

  it("renders a summary a person can read", () => {
    const text = renderHeaderAnalysis(analyzeHeaders(PHISH_VIA_GMAIL));
    expect(text).toContain("Likely origin: 8.8.8.8 (confidence: high)");
    expect(text).toContain("1. from mail.bulk-sender.example [8.8.8.8] by mx.google.com at 2026-12-01T14:14:08.000Z");
    expect(text).toContain("What the message claims (sender-controlled, unverified):");
    expect(text).toContain("dmarc: fail");
  });
});
