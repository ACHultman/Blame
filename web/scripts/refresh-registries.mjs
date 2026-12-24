// Rebuilds data/registries.json: IANA's map of which RDAP server answers for
// each TLD and address block, plus one fact IANA does not publish, which is
// whether each domain registry lets a web page read its answers (CORS).
//
//   npm run registries                   every registry, slowly
//   npm run registries -- --only a,b     only these hosts, keeping the rest
//
// It is slow on purpose. One request at a time, five seconds between requests
// to the same backend. About 300 registries share one backend, and asking it
// quickly gets the asker blocked for a quarter of an hour: I found out.
// A registry that says "too many requests" keeps the verdict it had.
import { Resolver } from "node:dns/promises";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ORIGIN = "https://achultman.github.io";
const file = fileURLToPath(new URL("../data/registries.json", import.meta.url));
const previous = JSON.parse(readFileSync(file, "utf8"));
const onlyArg = process.argv.indexOf("--only");
const only = onlyArg > 0 ? new Set(process.argv[onlyArg + 1].split(",")) : null;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const base = (url) => (url.endsWith("/") ? url : `${url}/`);

async function iana(name) {
  const response = await fetch(`https://data.iana.org/rdap/${name}.json`, { signal: AbortSignal.timeout(20_000) });
  if (!response.ok) throw new Error(`IANA answered ${response.status} for ${name}.json`);
  return response.json();
}

const resolver = new Resolver({ timeout: 3_000, tries: 2 });
async function backendOf(host) {
  try {
    return (await resolver.resolveCname(host))[0].toLowerCase();
  } catch {
    return host;
  }
}

/** One GET, as a browser on the site would send it. */
async function probe(url, tld) {
  try {
    const response = await fetch(`${url}domain/nic.${tld}`, {
      headers: { accept: "application/rdap+json", origin: ORIGIN },
      redirect: "follow",
      signal: AbortSignal.timeout(10_000),
    });
    const text = (await response.text()).slice(0, 300);
    if (response.status === 429 || /allowed queries exceeded|rate limit|too many/i.test(text)) return { limited: true };
    const header = response.headers.get("access-control-allow-origin");
    if (header === "*" || header === ORIGIN) return { cors: true };
    if (header) return { cors: false, note: "it sends a CORS header browsers reject" };
    return { cors: false, note: `HTTP ${response.status} with no CORS header` };
  } catch (err) {
    const code = err?.cause?.code ?? err?.name ?? "error";
    const why = /CERT|SIGNATURE/.test(code) ? "its TLS certificate did not verify" : code === "TimeoutError" ? "it did not answer in 10 seconds" : `the request failed (${code})`;
    return { cors: false, note: why };
  }
}

const [dns, ipv4, ipv6] = await Promise.all([iana("dns"), iana("ipv4"), iana("ipv6")]);
const today = new Date().toISOString().slice(0, 10);
const out = { generated: today, iana: { dns: dns.publication, ipv4: ipv4.publication, ipv6: ipv6.publication }, dns: {}, ipv4: {}, ipv6: {} };

for (const [name, registry] of [["ipv4", ipv4], ["ipv6", ipv6]]) {
  for (const [entries, urls] of registry.services) {
    const url = urls.find((u) => u.startsWith("https://"));
    if (url) out[name][base(url)] = entries;
  }
}

const lastAsked = new Map();
const verdicts = new Map();
let asked = 0;
for (const [tlds, urls] of dns.services) {
  const https = urls.find((u) => u.startsWith("https://"));
  if (!https) continue;
  const url = base(https);
  const host = new URL(url).host;
  const before = previous.dns[url];
  if (out.dns[url]) {
    out.dns[url].tlds.push(...tlds);
    continue;
  }
  let entry;
  if (only && !only.has(host)) {
    entry = before ? { ...before, tlds: undefined } : { cors: false, note: "not tested yet" };
  } else {
    const backend = await backendOf(host);
    const wait = (lastAsked.get(backend) ?? 0) + 5_000 - Date.now();
    if (wait > 0) await sleep(wait);
    const result = await probe(url, tlds[0]);
    lastAsked.set(backend, Date.now());
    asked += 1;
    if (result.limited) {
      const siblings = verdicts.get(backend) ?? 0;
      entry = siblings >= 3 ? { cors: true, basis: `same server as ${siblings} tested hosts (${backend})` } : before ? { ...before, tlds: undefined } : { cors: false, note: "rate limited when tested" };
      console.error(`${host}: rate limited, ${siblings >= 3 ? "judged by its backend" : "kept the previous verdict"}`);
    } else if (result.cors) {
      entry = { cors: true, basis: "tested" };
      verdicts.set(backend, (verdicts.get(backend) ?? 0) + 1);
    } else {
      entry = { cors: false, note: result.note };
    }
    if (before && before.cors !== entry.cors) console.error(`${host}: was ${before.cors ? "open" : "closed"}, now ${entry.cors ? "open" : `closed (${entry.note})`}`);
  }
  delete entry.tlds;
  out.dns[url] = { tlds: [...tlds], ...entry };
}

writeFileSync(file, `${JSON.stringify(out, null, 1)}\n`);
const all = Object.values(out.dns);
console.log(`${asked} registries asked. ${all.filter((e) => e.cors).length} of ${all.length} allow web pages. Wrote ${file}`);
