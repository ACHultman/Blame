import { describe, expect, it } from "vitest";
import { UserError } from "../src/errors.js";
import { renderReport } from "../src/render.js";
import { defang, defangAddress, draftAbuseReport, type ReportInput } from "../src/report.js";
import { ReportSchema } from "../src/schema.js";
import { PHISH_VIA_GMAIL } from "./samples.js";
import { world, type FakeDnsData } from "./helpers.js";

const DNS: FakeDnsData = { a: { "login.namecheap.com": ["104.19.250.10"], "namecheap.com": ["104.19.250.10"] } };

const PHISHING: ReportInput = {
  target: "https://login.namecheap.com/verify",
  incident_type: "phishing",
  summary: "This page imitates our company login form and collects passwords. Two employees received links to it.",
  evidence: {
    urls: ["https://login.namecheap.com/verify?id=7", "https://login.namecheap.com/verify?id=7"],
    observed_at: ["2026-12-01T14:05:00Z"],
  },
  reporter: { name: "Ada Example", organization: "Example Corp Security", email: "security@example.org" },
};

describe("draft_abuse_report", () => {
  it("addresses a phishing report to the hosting network and lists the registrar separately", async () => {
    const { deps } = world({ dns: DNS });
    const r = await draftAbuseReport(PHISHING, deps);
    expect(ReportSchema.safeParse(r).success).toBe(true);
    expect(r.to).toEqual(["abuse@cloudflare.com"]);
    expect(r.recipient).toMatchObject({ organization: "Cloudflare, Inc.", role: "hosting_network_abuse" });
    expect(r.other_recipients).toEqual([
      expect.objectContaining({ organization: "NameCheap, Inc.", emails: ["abuse@namecheap.com"] }),
    ]);
    expect(r.subject).toBe("Abuse report: phishing content involving login[.]namecheap[.]com");
  });

  it("uses the user's words and evidence, and nothing else about the incident", async () => {
    const { deps } = world({ dns: DNS });
    const { body } = await draftAbuseReport(PHISHING, deps);
    expect(body).toContain(PHISHING.summary);
    expect(body).toContain("  2026-12-01T14:05:00Z");
    expect(body).toContain("Ada Example\nExample Corp Security\nsecurity@example.org");
    // No evidence sections for evidence that was not given.
    expect(body).not.toMatch(/Source addresses|Full email headers|Log excerpt/);
    expect(body).not.toMatch(/\[your/);
  });

  it("defangs URLs and deduplicates them", async () => {
    const { deps } = world({ dns: DNS });
    const { body } = await draftAbuseReport(PHISHING, deps);
    expect(body).toContain("  hxxps[://]login[.]namecheap[.]com/verify?id=7");
    expect(body.match(/hxxps/g)).toHaveLength(1);
    expect(body).not.toContain("https://login.namecheap.com");
  });

  it("leaves addresses alone unless asked, and then defangs every one it wrote itself", async () => {
    const input: ReportInput = {
      target: "8.8.8.8",
      incident_type: "brute_force",
      summary: "Repeated failed SSH logins against our bastion host from this address.",
      evidence: {
        source_ips: ["8.8.8.8", "2606:4700:4700::1111"],
        observed_at: ["2026-12-01T14:05:00Z"],
        log_excerpt: "Dec  1 14:05:00 bastion sshd[1]: Failed password for root from 8.8.8.8 port 51234 ssh2",
      },
    };
    const plain = await draftAbuseReport(input, world().deps);
    expect(plain.subject).toBe("Abuse report: repeated unauthorized login attempts involving 8.8.8.8");
    expect(plain.body).toContain("- 8.8.8.8 is in 8.8.8.0/24 (GOGL), registered to Google LLC (source: https://rdap.arin.net/registry/ip/8.8.8.8)");

    const safe = await draftAbuseReport({ ...input, defang_addresses: true }, world().deps);
    expect(safe.subject).toBe("Abuse report: repeated unauthorized login attempts involving 8[.]8[.]8[.]8");
    expect(safe.body).toContain("Addresses and URLs in this message are defanged");
    expect(safe.body).toContain("  8[.]8[.]8[.]8\n  2606[:]4700[:]4700[:][:]1111");
    expect(safe.body).toContain(
      "- 8[.]8[.]8[.]8 is in 8[.]8[.]8[.]0/24 (GOGL), registered to Google LLC (source: hxxps[://]rdap[.]arin[.]net/registry/ip/8[.]8[.]8[.]8)",
    );
    // What the user supplied as evidence is quoted exactly, and labelled as such.
    expect(safe.body).toContain("Log excerpt (verbatim, not defanged):");
    expect(safe.body).toContain("Failed password for root from 8.8.8.8 port 51234");
    // Outside the quoted evidence, nothing is left that a mail client would turn into a link.
    const outside = safe.body.replace(/----- BEGIN LOG -----[\s\S]*----- END LOG -----/, "");
    expect(outside).not.toMatch(/https?:\/\/|\d+\.\d+\.\d+\.\d+/);
    // The recipient is still a working address.
    expect(safe.to).toEqual(["network-abuse@google.com"]);
  });

  it("defangs addresses of both families and passes anything else to defang()", () => {
    expect(defangAddress("8.8.8.8")).toBe("8[.]8[.]8[.]8");
    expect(defangAddress("2606:4700:4700::1111")).toBe("2606[:]4700[:]4700[:][:]1111");
    expect(defangAddress("example.com")).toBe("example[.]com");
  });

  it("does not defang evidence a second time when it arrives defanged", async () => {
    const { deps } = world({ dns: DNS });
    const { body } = await draftAbuseReport(
      {
        ...PHISHING,
        target: "hxxps://namecheap[.]com/login",
        evidence: { urls: ["hxxps://namecheap[.]com/login", "https://namecheap.com/login"] },
      },
      deps,
    );
    expect(body).toContain("  hxxps[://]namecheap[.]com/login");
    expect(body).not.toContain("[[.]]");
    // Live and defanged spellings of one URL are listed once.
    expect(body.match(/hxxps\[:\/\/\]namecheap\[\.\]com\/login/g)).toHaveLength(1);
  });

  it("shows its working: how the recipient was identified, with sources", async () => {
    const { deps } = world({ dns: DNS });
    const { body } = await draftAbuseReport(PHISHING, deps);
    expect(body).toContain(
      "- 104.19.250.10 is in 104.16.0.0/12 (CLOUDFLARENET), registered to Cloudflare, Inc. (source: https://rdap.arin.net/registry/ip/104.19.250.10)",
    );
    expect(body).toContain("- That range is announced by AS13335");
    expect(body).toContain("- Registration data retrieved 2026-12-24T12:00:00.000Z.");
  });

  it("passes on caveats about the recipient as warnings", async () => {
    const { deps } = world({ dns: DNS });
    const { warnings } = await draftAbuseReport(PHISHING, deps);
    expect(warnings.join("\n")).toMatch(/Cloudflare is a reverse proxy/);
    expect(warnings.join("\n")).toMatch(/remark about abuse reports: "All Cloudflare abuse reporting can be done via https/);
    expect(warnings.at(-1)).toMatch(/Read it before you send it/);
  });

  it("can be pointed at the registrar instead", async () => {
    const { deps } = world({ dns: DNS });
    const r = await draftAbuseReport({ ...PHISHING, send_to: "registrar" }, deps);
    expect(r.to).toEqual(["abuse@namecheap.com"]);
    expect(r.body).toMatch(/lists NameCheap, Inc\. as the registrar of the domain/);
    expect(r.body).toContain("namecheap[.]com is registered through NameCheap, Inc. (IANA ID 1068)");
  });

  it("refuses to draft without evidence", async () => {
    const { deps, fetch } = world({ dns: DNS });
    const empty = { ...PHISHING, evidence: { urls: ["  "], observed_at: [], email_headers: " " } };
    await expect(draftAbuseReport(empty, deps)).rejects.toThrow(UserError);
    await expect(draftAbuseReport(empty, deps)).rejects.toThrow(/will not draft a report with no evidence/);
    expect(fetch.calls).toEqual([]);
  });

  it("flags timestamps an abuse desk cannot use", async () => {
    const { deps } = world({ dns: DNS });
    const r = await draftAbuseReport(
      { ...PHISHING, evidence: { urls: ["https://login.namecheap.com/x"], observed_at: ["2026-12-01 14:05", "yesterday afternoon", "2026-12-01T14:05:00+01:00"] } },
      deps,
    );
    expect(r.warnings.filter((w) => /no timezone/.test(w))).toHaveLength(1);
    expect(r.warnings.filter((w) => /not a timestamp I can parse/.test(w))).toHaveLength(1);
    // Flagged, not silently rewritten.
    expect(r.body).toContain("  2026-12-01 14:05");
  });

  it("leaves placeholders, and says so, when the reporter is unknown", async () => {
    const { deps } = world({ dns: DNS });
    const r = await draftAbuseReport({ ...PHISHING, reporter: undefined }, deps);
    expect(r.body).toContain("[your name]\n[your contact email]");
    expect(r.warnings.join("\n")).toMatch(/Replace the bracketed placeholders/);
  });

  it("for spam with headers, reports to the network that actually sent it", async () => {
    const { deps } = world();
    const r = await draftAbuseReport(
      {
        target: "service@paypal.com",
        incident_type: "spam",
        summary: "Unsolicited message impersonating PayPal, received at a personal Gmail address.",
        evidence: { email_headers: PHISH_VIA_GMAIL, observed_at: ["2026-12-01T14:14:08Z"] },
      },
      deps,
    );
    expect(r.to).toEqual(["network-abuse@google.com"]);
    expect(r.subject).toBe("Abuse report: unsolicited bulk email involving 8.8.8.8");
    expect(r.body).toContain("(in connection with service@paypal[.]com)");
    expect(r.body).toContain("- The supplied headers show the message was delivered from 8.8.8.8 (basis: receiver spf record, confidence: high).");
    expect(r.body).toContain("----- BEGIN HEADERS -----\nDelivered-To: victim@gmail.com");
    expect(r.body).toContain("Subject: =?UTF-8?B?WW91ciBhY2NvdW50IGlzIGxpbWl0ZWQg4pqg?=");
  });

  it("warns that spam without headers is probably addressed to the wrong party", async () => {
    const { deps } = world({ dns: DNS });
    const r = await draftAbuseReport(
      { target: "namecheap.com", incident_type: "spam", summary: "Received unsolicited mail claiming to be from this domain.", evidence: { observed_at: ["2026-12-01T14:14:08Z"] } },
      deps,
    );
    expect(r.warnings[0]).toMatch(/No email headers were supplied.*From domain is forgeable/);
  });

  it("includes log excerpts verbatim for scanning reports against an IP", async () => {
    const { deps } = world();
    const log = "Dec  1 14:05:01 fw kernel: DROP IN=eth0 SRC=8.8.8.8 DST=198.51.100.7 PROTO=TCP DPT=22";
    const r = await draftAbuseReport(
      {
        target: "8.8.8.8",
        incident_type: "scanning",
        summary: "Repeated connection attempts to closed ports on our firewall.",
        evidence: { log_excerpt: log, source_ips: ["8.8.8.8"], observed_at: ["2026-12-01T14:05:01Z"] },
      },
      deps,
    );
    expect(r.to).toEqual(["network-abuse@google.com"]);
    expect(r.subject).toBe("Abuse report: unauthorized port scanning involving 8.8.8.8");
    expect(r.body).toContain(`----- BEGIN LOG -----\n${log}\n----- END LOG -----`);
    expect(r.body).toContain("The host may be compromised.");
    expect(r.other_recipients).toEqual([]);
  });

  it("tells you to use an IP when you report scanning by a domain", async () => {
    const { deps } = world({ dns: DNS });
    const r = await draftAbuseReport({ ...PHISHING, incident_type: "brute_force" }, deps);
    expect(r.warnings.join("\n")).toMatch(/come from IP addresses, not domains/);
  });

  it("produces a draft with no recipient, and a warning, when nobody can be found", async () => {
    const { deps } = world();
    const r = await draftAbuseReport(
      { target: "definitely-not-registered-blame-test.com", incident_type: "other", summary: "Something bad happened involving this name.", evidence: { urls: ["http://definitely-not-registered-blame-test.com/"] } },
      deps,
    );
    expect(r.to).toEqual([]);
    expect(r.recipient).toBeNull();
    expect(r.warnings.join("\n")).toMatch(/No abuse contact could be found.*no record of/s);
    expect(renderReport(r)).toContain("To: (no abuse mailbox found, see warnings)");
  });

  it("still rejects a private target", async () => {
    const { deps } = world();
    await expect(
      draftAbuseReport({ target: "192.168.1.1", incident_type: "scanning", summary: "Port scan from this address.", evidence: { source_ips: ["192.168.1.1"] } }, deps),
    ).rejects.toThrow(/private address/);
  });
});

describe("defang", () => {
  it("makes indicators unclickable", () => {
    expect(defang("https://evil.example.com/a.b")).toBe("hxxps[://]evil[.]example[.]com/a[.]b");
    expect(defang("evil.example.com")).toBe("evil[.]example[.]com");
  });

  it("is idempotent, so evidence that arrives defanged is not mangled", () => {
    const once = "hxxps[://]example[.]com/login";
    expect(defang(once)).toBe(once);
    expect(defang(defang("https://example.com/login"))).toBe(once);
    // The spellings people actually paste.
    expect(defang("hxxps://example[.]com/login")).toBe(once);
    expect(defang("hxxps[:]//example(.)com/login")).toBe(once);
    expect(defang("https://example[dot]com/login")).toBe(once);
    expect(defang("evil[.]example[.]com")).toBe("evil[.]example[.]com");
  });
});
