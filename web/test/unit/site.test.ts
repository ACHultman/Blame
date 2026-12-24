import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { bundle } from "./load.js";

const dist = fileURLToPath(new URL("../../dist/", import.meta.url));
const html = readFileSync(`${dist}index.html`, "utf8");
const script = readFileSync(`${dist}assets/${readdirSync(`${dist}assets`).find((f) => f.endsWith(".js")) ?? ""}`, "utf8");
const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)?.[1] ?? "";
const directive = (name: string): string[] => csp.split("; ").find((d) => d.startsWith(`${name} `))?.split(" ").slice(1) ?? [];

describe("the built page", () => {
  it("allows connections to exactly the hosts the code can contact", () => {
    expect(directive("connect-src")).toEqual(bundle.CONNECT_HOSTS.map((host) => `https://${host}`));
    expect(bundle.CONNECT_HOSTS).toContain("rdap.arin.net");
    expect(bundle.CONNECT_HOSTS).toContain("cloudflare-dns.com");
    expect(bundle.CONNECT_HOSTS).toContain("dns.google");
    // Never a wildcard, never IANA (the map is bundled), never a registry that failed the CORS test.
    expect(csp).not.toMatch(/\*|data\.iana\.org|rdap\.tznic\.or\.tz|unsafe/);
    for (const host of bundle.BROWSER_BLOCKED.keys()) expect(bundle.CONNECT_HOSTS).not.toContain(host);
  });

  it("locks everything else down", () => {
    expect(directive("default-src")).toEqual(["'none'"]);
    expect(directive("script-src")).toEqual(["'self'"]);
    expect(directive("style-src")).toEqual(["'self'"]);
    expect(directive("base-uri")).toEqual(["'none'"]);
    expect(directive("form-action")).toEqual(["'none'"]);
    expect(directive("require-trusted-types-for")).toEqual(["'script'"]);
    expect(directive("trusted-types")).toEqual(["'none'"]);
  });

  it("loads nothing from anywhere else", () => {
    const withoutPolicy = html.replace(csp, "");
    const urls = withoutPolicy.match(/https?:\/\/[^\s"'<)]+/g) ?? [];
    expect([...new Set(urls)]).toEqual(["https://github.com/ACHultman/Blame"]);
    expect(withoutPolicy).not.toMatch(/<script(?![^>]*src="assets\/)/);
    expect(withoutPolicy).not.toMatch(/style=|<style|onclick|onload|onerror/i);
  });

  it("ships no HTML sinks, no eval, no storage and no beacons", () => {
    for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage", "indexedDB", "document.cookie", "sendBeacon", "XMLHttpRequest", "WebSocket", "serviceWorker"]) {
      expect(script, sink).not.toContain(sink);
    }
  });

  it("covers the TLDs people actually ask about", () => {
    for (const host of ["rdap.verisign.com", "rdap.publicinterestregistry.org", "pubapi.registry.google", "rdap.nominet.uk", "rdap.identitydigital.services", "rdap.centralnic.com"]) {
      expect(bundle.REGISTRY_HOSTS, host).toContain(host);
    }
    expect(bundle.RIR_HOSTS).toEqual(["rdap.afrinic.net", "rdap.apnic.net", "rdap.arin.net", "rdap.db.ripe.net", "rdap.lacnic.net"]);
  });
});
