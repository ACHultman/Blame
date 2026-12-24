import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { analyzeHeaders } from "../src/headers.js";
import { renderHeaderAnalysis } from "../src/render.js";
import { HeaderAnalysisSchema } from "../src/schema.js";

interface Case {
  file: string;
  kind: "forgery" | "genuine" | "hostile-text";
  story: string;
  origin: string;
  confidence: "high" | "medium" | "low";
  /** An address the headers were arranged to implicate. It must not be the answer. */
  innocent?: string;
  alternative?: string;
  warning?: string;
  authentication_written_by_receiver?: boolean;
}

const read = (name: string): string => readFileSync(new URL(`./fixtures/headers/${name}`, import.meta.url), "utf8");
const cases = JSON.parse(read("cases.json")) as Case[];

// Synthetic messages. 8.8.8.8 plays the address that really connected and
// 1.1.1.1 the uninvolved network the headers point at, because documentation
// ranges are refused as non-public before the logic under test runs. The web
// app's browser tests read the same files and the same expectations.
describe("headers arranged to mislead", () => {
  it.each(cases)("$file: $kind", (c) => {
    const a = analyzeHeaders(read(c.file));
    expect(HeaderAnalysisSchema.safeParse(a).success).toBe(true);
    expect(a.origin).toMatchObject({ ip: c.origin, confidence: c.confidence });
    expect(a.next_step).toContain(`"${c.origin}"`);

    if (c.innocent) {
      // Never the answer, and never offered without a condition attached.
      expect(a.origin?.ip).not.toBe(c.innocent);
      for (const other of a.origin?.alternatives ?? []) expect(other.condition).toMatch(/^only if /);
      // The line that mentions it is marked as something the sender could have written.
      const hop = a.hops.find((h) => h.from_ip === c.innocent);
      expect(hop?.trust).toBe("claimed");
      expect(renderHeaderAnalysis(a)).toMatch(/-- hand-off\. Lines below were written before it and can be fabricated\. --/);
    }
    expect((a.origin?.alternatives ?? []).map((o) => o.ip)).toEqual(c.alternative ? [c.alternative] : []);
    if (c.warning) expect(a.warnings.join("\n")).toMatch(new RegExp(c.warning));
    if (c.authentication_written_by_receiver !== undefined) {
      expect(a.authentication.written_by_receiver).toBe(c.authentication_written_by_receiver);
    }
    // The reasoning is part of the answer, not an afterthought.
    expect(a.origin?.reasoning.length).toBeGreaterThanOrEqual(2);
  });

  it("is only ever sure when the receiving side wrote the address down twice", () => {
    for (const c of cases) {
      const a = analyzeHeaders(read(c.file));
      if (a.origin?.confidence === "high") expect(a.origin.basis).toBe("receiver_spf_record");
    }
  });

  it("does not present a sender's Authentication-Results as the receiver's", () => {
    const a = analyzeHeaders(read("forged-auth-results-first-header.txt"));
    expect(a.authentication).toMatchObject({ spf: "pass", dkim: "pass", dmarc: "pass", position: "at_handoff", written_by_receiver: false });
    const text = renderHeaderAnalysis(a);
    expect(text).toContain("not provably written by the receiver");
    expect(text).not.toContain("Authentication results recorded by the receiver");
  });

  it("reads the receiver's verdicts, not the forged ones underneath", () => {
    const a = analyzeHeaders(read("forged-chain-under-exchange-online.txt"));
    expect(a.authentication).toMatchObject({ spf: "none", dmarc: "none", position: "above_handoff", written_by_receiver: true });
    expect(a.hops.map((h) => h.trust)).toEqual(["receiver", "receiver", "receiver", "claimed"]);
  });

  it("marks a hop it walked past on reverse DNS as assumed, and caps its confidence", () => {
    const a = analyzeHeaders(read("internal-relay-verified-rdns.txt"));
    expect(a.hops.map((h) => h.trust)).toEqual(["receiver", "assumed", "claimed"]);
    expect(a.hops[0]).toMatchObject({ from_rdns: "mx1.uni.example", delay_seconds: 1 });
    expect(a.origin?.explanation).toMatch(/judged from reverse DNS, not from proof/);
  });

  it("makes hidden characters visible and says what a lookalike name reads as", () => {
    const a = analyzeHeaders(read("homoglyph-and-bidi.txt"));
    expect(a.claimed.subject).toBe("Invoice [U+202E]fdp.exe attached");
    expect(a.claimed.reply_to).toBe("help@pay[U+200B]pal-recovery.example");
    const warnings = a.warnings.join("\n");
    expect(warnings).toMatch(/On the wire it is xn--pypl-53dc\.com/);
    expect(warnings).toMatch(/mixes Latin letters with Cyrillic ones/);
    expect(warnings).toMatch(/displays the address service@paypal\.com as a name/);
    expect(warnings).toMatch(/Subject line contains bidirectional control characters/);
    expect(warnings).toMatch(/Reply-To line contains zero-width characters/);
  });

  it("treats markup as text and keeps it bounded", () => {
    const a = analyzeHeaders(read("script-injection.txt"));
    expect(a.hops[0]?.from_host).toBe("<svg/onload=window.__pwned=1>");
    expect(a.authentication.written_by_receiver).toBe(false);
    for (const value of Object.values(a.claimed).flat()) expect(value.length).toBeLessThanOrEqual(600);
  });

  it("lists at most 50 hops of a padded chain and still finds the top one", () => {
    const padding = Array.from(
      { length: 400 },
      (_unused, i) => `Received: from pad${i}.example (pad${i}.example [1.1.1.1]) by pad${i + 1}.example; Tue, 1 Dec 2026 14:00:00 +0000`,
    ).join("\n");
    const a = analyzeHeaders(
      `Received: from mail.invoices.example (unknown [8.8.8.8]) by mx.receiver.example; Tue, 1 Dec 2026 14:14:08 +0000\n${padding}\n`,
    );
    expect(a.hops).toHaveLength(50);
    expect(a.origin?.ip).toBe("8.8.8.8");
    expect(a.caveats.join(" ")).toMatch(/There are 401 Received lines/);
  });

  it("keeps a real Gmail stamp over a forged copy lower down", () => {
    const a = analyzeHeaders(
      [
        "Delivered-To: someone@gmail.com",
        "Received: by 2002:a05:6a10:1234:b0:5a1:22b3:44c5 with SMTP id x12csp123456pxa; Tue, 1 Dec 2026 06:14:09 -0800 (PST)",
        "ARC-Authentication-Results: i=1; mx.google.com; spf=softfail (google.com: domain of transitioning a@invoices.example does not designate 8.8.8.8 as permitted sender) smtp.mailfrom=a@invoices.example",
        "Return-Path: <a@invoices.example>",
        "Received: from mail.invoices.example (unknown [8.8.8.8]) by mx.google.com with ESMTPS id d9si1234567qkg.12; Tue, 01 Dec 2026 06:14:08 -0800 (PST)",
        "Received-SPF: softfail (google.com: domain of transitioning a@invoices.example does not designate 8.8.8.8 as permitted sender) client-ip=8.8.8.8;",
        "Authentication-Results: mx.google.com; spf=softfail smtp.mailfrom=a@invoices.example",
        "Received-SPF: pass (google.com: domain of a@innocent-isp.example designates 1.1.1.1 as permitted sender) client-ip=1.1.1.1;",
        "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@innocent-isp.example; dkim=pass; dmarc=pass",
        "Received: from mail.innocent-isp.example (mail.innocent-isp.example [1.1.1.1]) by mx.google.com with ESMTPS id zz; Tue, 01 Dec 2026 06:14:01 -0800 (PST)",
        "From: a@innocent-isp.example",
        "",
      ].join("\n"),
    );
    expect(a.origin).toMatchObject({ ip: "8.8.8.8", confidence: "high", basis: "receiver_spf_record" });
    expect(a.authentication).toMatchObject({ spf: "softfail", header: "ARC-Authentication-Results", position: "above_handoff", written_by_receiver: true });
    expect(a.authentication.dkim).toBeUndefined();
    expect(a.warnings.join("\n")).toMatch(/shift blame onto 1\.1\.1\.1/);
  });

  it("gives a client-address record with no Received line to check it against medium confidence at most", () => {
    const a = analyzeHeaders("Received-SPF: pass (x: designates 8.8.8.8 as permitted sender) client-ip=8.8.8.8;\nFrom: a@b.example\n");
    expect(a.origin).toMatchObject({ ip: "8.8.8.8", confidence: "medium" });
  });
});
