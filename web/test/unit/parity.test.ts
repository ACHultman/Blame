import { describe, expect, it } from "vitest";
import { NOW, recordedFetch } from "../recorded.js";
import { bundle, headerFiles, headerFixture, server } from "./load.js";

/**
 * The page and the MCP server must give the same analysis for the same
 * answers. These tests run the page's bundle and the server's compiled dist/
 * side by side against one set of recorded responses and compare the results
 * whole, not field by field.
 */

function serverDeps(resolver: "cloudflare" | "google") {
  const fetch = recordedFetch();
  const http = new server.HttpClient({ fetch: (url, init) => fetch(url, init), minGapMs: 0 });
  const doh = server.DOH_RESOLVERS.find((r) => r.id === resolver);
  if (!doh) throw new Error("no such resolver");
  return { deps: { http, bootstrap: new server.Bootstrap(http), dns: server.dohDns(doh, { fetch: (url, init) => fetch(url, init) }), now: () => NOW }, fetch };
}

function page() {
  const fetch = recordedFetch();
  return { engine: new bundle.Engine({ fetch, now: () => NOW, minGapMs: 0 }), fetch };
}

describe("header analysis", () => {
  it.each(headerFiles)("%s: the page and the server agree", (file) => {
    const raw = headerFixture(file);
    const { engine, fetch } = page();
    expect(engine.headers(raw)).toEqual(server.analyzeHeaders(raw));
    expect(fetch.calls).toEqual([]);
    expect(engine.requests).toEqual([]);
  });
});

describe.each(["cloudflare", "google"] as const)("lookups, with DNS through %s", (resolver) => {
  it.each(["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "193.0.6.139", "196.216.2.1", "example.com", "https://example.com/login?next=1", "abuse@example.com"])(
    "%s: the page and the server agree",
    async (target) => {
      const { engine } = page();
      const plan = await engine.plan(target, resolver);
      const fromPage = await engine.lookup(plan, resolver);
      const fromServer = await server.whoToBlame(target, serverDeps(resolver).deps);
      expect(fromPage.findings).toEqual(fromServer);
      expect(fromPage.browserLimited).toBe(false);
      expect(fromServer.contacts.length).toBeGreaterThan(0);
    },
  );

  it("a domain whose registry links to the registrar: the same, minus the one hop the page does not make", async () => {
    const { engine, fetch } = page();
    const plan = await engine.plan("pages.dev", resolver);
    const fromPage = await engine.lookup(plan, resolver);
    const fromServer = await server.whoToBlame("pages.dev", serverDeps(resolver).deps);

    // The server asked the registrar. The page did not, and says so.
    expect(fetch.calls.some((url) => url.includes("rdap.cloudflare.com"))).toBe(false);
    expect(fromPage.browserLimited).toBe(true);
    const extra = fromPage.findings.failed_lookups.filter((f) => !fromServer.failed_lookups.some((s) => s.step === f.step));
    expect(extra).toHaveLength(1);
    expect(extra[0]?.reason).toMatch(/rdap\.cloudflare\.com is not one of the registries this page is allowed to contact/);

    // Who to report to does not depend on that hop.
    expect(fromPage.findings.contacts).toEqual(fromServer.contacts);
    expect(fromPage.findings.addresses).toEqual(fromServer.addresses);
    expect(fromPage.findings.mail).toEqual(fromServer.mail);
    expect(fromPage.findings.domain?.registrar).toEqual(fromServer.domain?.registrar);
  });
});

describe("drafted reports", () => {
  it("the page's draft is the server's draft with addresses defanged", async () => {
    const input = {
      target: "8.8.8.8",
      incident_type: "brute_force" as const,
      summary: "Repeated SSH login attempts against my server.",
      evidence: { observed_at: ["2026-12-01T10:00:00Z"], source_ips: ["8.8.8.8"], log_excerpt: "Dec  1 10:00:00 host sshd[1]: Failed password for root from 8.8.8.8" },
    };
    const { engine } = page();
    const fromPage = await engine.draft(input, "cloudflare");
    const fromServer = await server.draftAbuseReport({ ...input, defang_addresses: true }, serverDeps("cloudflare").deps);
    expect(fromPage.report).toEqual(fromServer);
    expect(fromPage.report.body).toContain("8[.]8[.]8[.]8");
    // The log line is evidence. It is quoted as it was written.
    expect(fromPage.report.body).toContain("Failed password for root from 8.8.8.8");
  });
});
