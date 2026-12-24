import { describe, expect, it } from "vitest";
import { whoToBlame } from "../src/blame.js";
import { draftAbuseReport } from "../src/report.js";
import { RECORDED, fixture, world } from "./helpers.js";

// Registry records written by an adversary. Synthetic: built on the shape of
// the recorded ARIN answer for 8.8.8.8, with every text field replaced.
const hostile = (name: string) => world({ routes: { ...RECORDED, "https://rdap.arin.net/registry/ip/8.8.8.8": fixture(`hostile/${name}`) } });

describe("a registry record that carries markup and a mailto injection", () => {
  it("keeps the text as text and refuses addresses that are not plainly addresses", async () => {
    const { deps, fetch } = hostile("rdap-script-injection");
    const findings = await whoToBlame("8.8.8.8", deps);
    const emails = findings.contacts.flatMap((c) => c.emails);
    expect(emails).toEqual(["abuse@example.net"]);
    expect(JSON.stringify(findings)).not.toContain("victim@example.org");
    expect(JSON.stringify(findings)).not.toContain("onload=alert");
    // The record's "related" link points at a host nobody asked about. It is not followed.
    expect(fetch.calls.some((url) => url.includes("evil.example"))).toBe(false);
  });

  it("drafts a report addressed only to the plain address", async () => {
    const { deps } = hostile("rdap-script-injection");
    const report = await draftAbuseReport({ target: "8.8.8.8", incident_type: "scanning", summary: "Port scans against my server.", evidence: { observed_at: ["2026-12-01T10:00:00Z"] } }, deps);
    expect(report.to).toEqual(["abuse@example.net"]);
  });
});

describe("a block registered to a private person", () => {
  it("names no one and passes on no personal contact details", async () => {
    const { deps } = hostile("rdap-individual");
    const findings = await whoToBlame("8.8.8.8", deps);
    const text = JSON.stringify(findings);
    for (const personal of ["Jordan", "jordan.personal@example.org", "555-0142", "Example Lane"]) expect(text).not.toContain(personal);
    expect(findings.contacts.flatMap((c) => c.emails)).toEqual([]);
    expect(findings.contacts).toEqual([]);
    expect(findings.caveats.join(" ")).toMatch(/files a named individual as its abuse contact/);
  });
});

describe("a record with a lookalike name and a bidi override", () => {
  it("shows the override as a code point and says the name mixes alphabets", async () => {
    const { deps } = hostile("rdap-bidi-homoglyph");
    const findings = await whoToBlame("8.8.8.8", deps);
    const text = JSON.stringify(findings);
    expect(text).not.toMatch(/[\u202a-\u202e\u200b]/);
    expect(findings.addresses[0]?.network?.organization).toContain("[U+202E]");
    expect(findings.caveats.join(" ")).toMatch(/mixes Latin letters with Cyrillic ones\. Read quickly it looks like "google llc/);
  });
});
