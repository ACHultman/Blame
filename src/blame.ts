import { parse as parseHost } from "tldts";
import { lookupAsn } from "./asn.js";
import type { Dns } from "./dns.js";
import { LookupError, describeError } from "./errors.js";
import type { HttpClient } from "./http.js";
import { normalizeTarget, type Target } from "./input.js";
import { parseIp, specialPurpose, type ParsedIp } from "./ip.js";
import { mailProvider, reverseProxy } from "./providers.js";
import type { Bootstrap } from "./rdap/bootstrap.js";
import {
  looksLikeDomain,
  looksLikeNetwork,
  parseDomain,
  parseNetwork,
  roleContactOnly,
  type Contact,
  type DomainRecord,
  type NetworkRecord,
} from "./rdap/parse.js";
import type { AddressOut, ContactOut, DomainOut, Findings, NetworkOut } from "./schema.js";
import { latinSkeleton, scriptsIn } from "./text.js";

export interface Deps {
  http: HttpClient;
  bootstrap: Bootstrap;
  dns: Dns;
  now?: () => number;
}

/** A whole who_to_blame call gets this long. Individual requests get less. */
const OVERALL_BUDGET_MS = 20_000;
const MAX_WEB_V4 = 2;
const MAX_WEB_V6 = 1;
const CYMRU = "Team Cymru IP-to-ASN, origin.asn.cymru.com";

type Failure = Findings["failed_lookups"][number];

interface DomainLookup {
  record: DomainRecord;
  sources: string[];
}

async function lookupDomain(
  domain: string,
  deps: Deps,
  signal: AbortSignal,
  failures: Failure[],
): Promise<DomainLookup | null> {
  const tld = domain.slice(domain.lastIndexOf(".") + 1);
  const service = await deps.bootstrap.forDomain(domain, signal);
  if (service.base === null) {
    failures.push({
      step: `RDAP lookup for ${domain}`,
      reason:
        `The .${tld} registry does not publish an RDAP service (it is absent from IANA's bootstrap registry), ` +
        `so I cannot get registrar data for this domain. Its WHOIS server is listed at ` +
        `https://www.iana.org/domains/root/db/${tld}.html. The hosting and mail findings below do not depend on this.`,
    });
    return null;
  }

  let response;
  try {
    response = await deps.http.getJson(`${service.base}domain/${domain}`, { signal });
  } catch (err) {
    const reason =
      err instanceof LookupError && err.kind === "not_found"
        ? service.via === "iana-bootstrap"
          ? `The .${tld} registry has no record of ${domain}. It is not registered, or was deleted recently.`
          : `No RDAP record found for ${domain}. Either it is not registered or .${tld} has no RDAP service.`
        : describeError(err, `RDAP lookup for ${domain}`);
    failures.push({ step: `RDAP lookup for ${domain}`, reason });
    return null;
  }
  if (!looksLikeDomain(response.body)) {
    failures.push({ step: `RDAP lookup for ${domain}`, reason: "The registry's answer was not an RDAP domain object." });
    return null;
  }

  const record = parseDomain(response.body);
  if (!record.name) record.name = domain;
  const sources = [response.url];

  // Registries for .com and .net are "thin": they know the registrar, and the
  // registrar knows the registrant. One extra hop, one attempt, short timeout.
  // Registrar RDAP servers are less reliable than registry ones.
  if (record.registrarRdapUrl) {
    try {
      const second = await deps.http.getJson(record.registrarRdapUrl, { signal, maxRetries: 0, timeoutMs: 4_000 });
      if (looksLikeDomain(second.body)) {
        const fromRegistrar = parseDomain(second.body);
        if (fromRegistrar.registrant) record.registrant = fromRegistrar.registrant;
        record.redactedFields = [...new Set([...record.redactedFields, ...fromRegistrar.redactedFields])];
        if (record.registrar && !record.registrar.abuse && fromRegistrar.registrar?.abuse) {
          record.registrar.abuse = fromRegistrar.registrar.abuse;
        }
        sources.push(second.url);
      }
    } catch (err) {
      failures.push({
        step: `Registrar RDAP lookup for ${domain}`,
        reason: `${describeError(err, `Registrar RDAP lookup for ${domain}`)} Registrant details are missing as a result. The registrar and its abuse contact came from the registry and are unaffected.`,
      });
    }
  }
  return { record, sources };
}

interface NetworkLookup {
  record: NetworkRecord;
  source: string;
}

async function lookupNetwork(ip: ParsedIp, deps: Deps, signal: AbortSignal): Promise<NetworkLookup> {
  const service = await deps.bootstrap.forIp(ip, signal);
  if (service.base === null) {
    throw new LookupError("not_found", `No regional registry is listed for ${ip.address}. The block may be unallocated.`);
  }
  const response = await deps.http.getJson(`${service.base}ip/${ip.address}`, { signal });
  if (!looksLikeNetwork(response.body)) {
    throw new LookupError("bad_response", "The registry's answer was not an RDAP network object.", { url: response.url });
  }
  return { record: parseNetwork(response.body), source: response.url };
}

function networkOut(lookup: NetworkLookup): NetworkOut {
  const { record, source } = lookup;
  return {
    ...(record.handle ? { handle: record.handle } : {}),
    ...(record.name ? { name: record.name } : {}),
    ...(record.startAddress && record.endAddress ? { range: `${record.startAddress} - ${record.endAddress}` } : {}),
    cidrs: record.cidrs,
    ...(record.organization ? { organization: record.organization } : {}),
    ...(record.country ? { country: record.country } : {}),
    ...(record.type ? { type: record.type } : {}),
    registry_remarks: record.abuseRemarks,
    source,
  };
}

interface ResolvedAddress {
  out: AddressOut;
  lookup: NetworkLookup | null;
}

async function describeAddress(
  ip: ParsedIp,
  role: AddressOut["role"],
  hostname: string | undefined,
  deps: Deps,
  signal: AbortSignal,
  failures: Failure[],
): Promise<ResolvedAddress> {
  const [network, asn] = await Promise.allSettled([lookupNetwork(ip, deps, signal), lookupAsn(ip, deps.dns)]);

  if (network.status === "rejected") {
    failures.push({ step: `RDAP lookup for ${ip.address}`, reason: describeError(network.reason, `RDAP lookup for ${ip.address}`) });
  }
  if (asn.status === "rejected") {
    failures.push({ step: `ASN lookup for ${ip.address}`, reason: describeError(asn.reason, `ASN lookup for ${ip.address}`) });
  }

  const lookup = network.status === "fulfilled" ? network.value : null;
  let asnOut: AddressOut["asn"] = null;
  if (asn.status === "fulfilled" && asn.value) {
    asnOut = {
      number: asn.value.number,
      ...(asn.value.name ? { name: asn.value.name } : {}),
      ...(asn.value.prefix ? { announced_prefix: asn.value.prefix } : {}),
      source: CYMRU,
    };
  } else if (lookup?.record.originAsns[0]) {
    asnOut = { number: lookup.record.originAsns[0], source: lookup.source };
  }

  return {
    out: {
      address: ip.address,
      role,
      ...(hostname ? { hostname } : {}),
      network: lookup ? networkOut(lookup) : null,
      asn: asnOut,
    },
    lookup,
  };
}

function networkContact(
  address: ResolvedAddress,
  role: ContactOut["role"],
  reportHereFor: string,
  caveats: string[],
): ContactOut | null {
  const { lookup, out } = address;
  if (!lookup) return null;
  const { record, source } = lookup;
  const organization = record.organization ?? record.name;
  if (record.registrantIsIndividual) {
    caveats.push(
      `The registry lists a private individual as the registrant of the block containing ${out.address}. I do not ` +
        `repeat their name. The network is identified by its registry name and its abuse contact.`,
    );
  }
  const base = { role, ...(organization ? { organization } : {}), report_here_for: reportHereFor, source };

  // A published abuse contact is normally a desk. Where the registry files a
  // named person under the abuse role, a mailbox named for a role still
  // stands. Their own mailbox and their phone number do not.
  const screened = record.abuseContacts.map((c) => (c.kind === "individual" ? roleContactOnly(c) : { contact: c, withheld: false }));
  const abuseContacts = screened.map((s) => s.contact).filter((c) => c.emails.length + c.urls.length + c.phones.length > 0);
  const abuse: Contact | undefined = abuseContacts[0];
  const personalAbuseContact = screened.some((s) => s.withheld);
  // Only when the proxy also owns the address block. GitHub Pages, for one,
  // is announced by Fastly from GitHub's own addresses, and GitHub is the one to tell.
  const proxyName = reverseProxy(out.asn?.number);
  const proxy = proxyName && organization?.toLowerCase().includes(proxyName.toLowerCase()) ? proxyName : undefined;

  if (abuse) {
    const contact: ContactOut = {
      ...base,
      emails: [...new Set(abuseContacts.flatMap((c) => c.emails))].slice(0, 3),
      phones: abuse.phones.slice(0, 1),
      urls: [...new Set(abuseContacts.flatMap((c) => c.urls))].slice(0, 2),
      confidence: "high",
    };
    if (proxy && out.role === "web") {
      contact.confidence = "medium";
      contact.confidence_note =
        `${proxy} is a reverse proxy here. This is the published abuse contact for the address, but the content ` +
        `lives on an origin server that only ${proxy} can identify. Report to ${proxy} and ask them to pass it on.`;
      caveats.push(
        `${out.hostname ?? out.address} is served through ${proxy}, which fronts other people's servers. ` +
          `The real host is hidden behind it.`,
      );
    } else if (proxy && out.role === "queried") {
      caveats.push(
        `${out.address} is announced by ${proxy}, whose network mostly fronts other people's servers. If this ` +
          `address served you content, the origin is somewhere behind it and only ${proxy} knows where.`,
      );
    }
    return contact;
  }

  // No abuse contact. A technical or admin contact is the next best thing,
  // but only a role desk: a named person's own details are not passed on.
  const others = record.otherContacts.map(roleContactOnly);
  const fallback = others.find((o) => o.contact.emails.length > 0)?.contact;
  if (!fallback && personalAbuseContact) {
    caveats.push(
      `The registry record for ${out.address} (${record.handle ?? "no handle"}) files a named individual as its ` +
        `abuse contact, with what looks like their own mailbox. I do not pass on personal contact details. The ` +
        `record itself is public, at ${source}.`,
    );
    return null;
  }
  if (!fallback && others.some((o) => o.withheld)) {
    caveats.push(
      `The registry record for ${out.address} (${record.handle ?? "no handle"}) has no abuse contact. The only ` +
        `contacts it lists are named individuals, and I do not pass on personal contact details. The record itself ` +
        `is public, at ${source}.`,
    );
    return null;
  }
  if (fallback) {
    return {
      ...base,
      emails: fallback.emails.slice(0, 2),
      phones: fallback.phones.slice(0, 1),
      urls: [],
      confidence: "low",
      confidence_note:
        `The registry record has no abuse contact. This is the ${fallback.roles.join("/")} contact, ` +
        `which may or may not handle complaints.`,
    };
  }

  caveats.push(
    `The registry record for ${out.address} (${record.handle ?? "no handle"}) publishes no contact email at all.` +
      (record.port43 ? ` The registry's WHOIS at ${record.port43} sometimes has more.` : ""),
  );
  return null;
}

/**
 * An organisation's name is repeated. A person's is not: the name field is
 * passed on only when the server says the registrant is an organisation.
 * Registrars fill it with placeholders, company names and people's names
 * alike, and nothing else in the record says which.
 */
function registrantOut(registrant: NonNullable<DomainRecord["registrant"]>): NonNullable<DomainOut["registrant"]> {
  const named = registrant.kind === "org" || registrant.kind === "group";
  const individual = !registrant.redacted && !registrant.organization && Boolean(registrant.name) && !named;
  return {
    ...(registrant.name && named ? { name: registrant.name } : {}),
    ...(registrant.organization ? { organization: registrant.organization } : {}),
    redacted: registrant.redacted,
    ...(individual ? { individual: true } : {}),
  };
}

function domainOut(lookup: DomainLookup): DomainOut {
  const { record, sources } = lookup;
  return {
    name: record.name,
    ...(record.registrar?.name ? { registrar: record.registrar.name } : {}),
    ...(record.registrar?.ianaId ? { registrar_iana_id: record.registrar.ianaId } : {}),
    ...(record.registered ? { registered: record.registered } : {}),
    ...(record.expires ? { expires: record.expires } : {}),
    status: record.status,
    nameservers: record.nameservers,
    registrant: record.registrant ? registrantOut(record.registrant) : null,
    redacted_fields: record.redactedFields,
    sources,
  };
}

function registrarContact(lookup: DomainLookup, caveats: string[]): ContactOut | null {
  const { record, sources } = lookup;
  const abuse = record.registrar?.abuse;
  const name = record.registrar?.name;
  if (!abuse) {
    if (name) {
      caveats.push(
        `The registry names ${name} as registrar but publishes no abuse contact for it. ` +
          `ICANN-accredited registrars must list one on their website.`,
      );
    }
    return null;
  }
  return {
    role: "registrar_abuse",
    ...(name ? { organization: name } : {}),
    emails: abuse.emails.slice(0, 2),
    phones: abuse.phones.slice(0, 1),
    urls: abuse.urls.slice(0, 2),
    report_here_for:
      `The domain ${record.name} itself: phishing, malware distribution, or a name registered to impersonate someone. ` +
      `The registrar can suspend the domain. It does not host the content.`,
    confidence: "high",
    source: sources[0] ?? "RDAP",
  };
}

function contactKey(contact: ContactOut): string {
  // Same mailbox, same desk, whatever the legal entity is called this time.
  if (contact.emails.length > 0) return [...contact.emails].sort().join(",");
  return `${contact.organization ?? ""}|${contact.urls.join(",")}`;
}

async function resolveAll(
  host: string,
  dns: Dns,
  failures: Failure[],
): Promise<{ v4: string[]; v6: string[] }> {
  const [v4, v6] = await Promise.allSettled([dns.resolve4(host), dns.resolve6(host)]);
  if (v4.status === "rejected" && v6.status === "rejected") {
    failures.push({ step: `DNS A/AAAA lookup for ${host}`, reason: describeError(v4.reason, `DNS A/AAAA lookup for ${host}`) });
  }
  return {
    v4: v4.status === "fulfilled" ? v4.value : [],
    v6: v6.status === "fulfilled" ? v6.value : [],
  };
}

/** Drops anything that is not a public address. Split-horizon DNS happens. */
function publicIps(addresses: string[], host: string, caveats: string[]): ParsedIp[] {
  const out: ParsedIp[] = [];
  for (const address of addresses) {
    const ip = parseIp(address);
    if (!ip) continue;
    const special = specialPurpose(ip);
    if (special) {
      caveats.push(`${host} resolves to ${ip.address}, which is ${special}. Skipped: there is no public owner.`);
      continue;
    }
    out.push(ip);
  }
  return out;
}

async function blameDomain(target: Target, deps: Deps, signal: AbortSignal, findings: Findings): Promise<void> {
  const host = target.host ?? "";
  const registrable = target.registrableDomain ?? host;
  const failures = findings.failed_lookups;
  const caveats = findings.caveats;

  const domainPromise = lookupDomain(registrable, deps, signal, failures);

  const webPromise = (async (): Promise<ResolvedAddress[]> => {
    const { v4, v6 } = await resolveAll(host, deps.dns, failures);
    const ips = [
      ...publicIps(v4, host, caveats).slice(0, MAX_WEB_V4),
      ...publicIps(v6, host, caveats).slice(0, MAX_WEB_V6),
    ];
    const total = v4.length + v6.length;
    if (total > ips.length && ips.length > 0) {
      caveats.push(`${host} has ${total} addresses. I looked up ${ips.length} of them.`);
    }
    return Promise.all(ips.map((ip) => describeAddress(ip, "web", host, deps, signal, failures)));
  })();

  const mailPromise = (async (): Promise<{ mail: Findings["mail"]; address: ResolvedAddress | null }> => {
    let records;
    try {
      records = await deps.dns.resolveMx(host);
      if (records.length === 0 && host !== registrable) records = await deps.dns.resolveMx(registrable);
    } catch (err) {
      failures.push({ step: `DNS MX lookup for ${host}`, reason: describeError(err, `DNS MX lookup for ${host}`) });
      return { mail: null, address: null };
    }
    const mx = records
      .map((r) => ({ host: r.exchange.toLowerCase().replace(/\.$/, ""), priority: r.priority }))
      .sort((a, b) => a.priority - b.priority);
    // RFC 7505 "null MX": a single record pointing at the root means no mail, ever.
    const real = mx.filter((r) => r.host !== "");
    if (real.length === 0) return { mail: { mx: [], null_mx: mx.length > 0 }, address: null };

    const primary = real[0];
    const provider = mailProvider(parseHost(primary?.host ?? "").domain);
    const mail: Findings["mail"] = { mx: real.slice(0, 5), ...(provider ? { provider } : {}), null_mx: false };
    if (!primary) return { mail, address: null };

    const { v4, v6 } = await resolveAll(primary.host, deps.dns, failures);
    const ip = publicIps([...v4, ...v6], primary.host, caveats)[0];
    if (!ip) return { mail, address: null };
    return { mail, address: await describeAddress(ip, "mail", primary.host, deps, signal, failures) };
  })();

  const [domain, web, mail] = await Promise.all([domainPromise, webPromise, mailPromise]);

  if (domain) {
    findings.domain = domainOut(domain);
    if (domain.record.registrant?.redacted || (!domain.record.registrant && domain.record.redactedFields.length > 0)) {
      caveats.push(
        "The registrant's identity is redacted. That is the norm since 2018 and says nothing about the owner's " +
          "intent. You do not need it: the registrar knows who its customer is, and its abuse contact is the " +
          "channel for reaching them.",
      );
    } else if (findings.domain.registrant?.individual) {
      caveats.push(
        "The registrant is listed by name with no organisation, which usually means a private person. The name is " +
          "in the public record and I do not repeat it. The registrar's abuse contact is the channel for reaching them.",
      );
    } else if (!domain.record.registrant) {
      caveats.push(
        "No registrant details were returned. Registries often leave those to the registrar, and registrars " +
          "often withhold them. The registrar abuse contact does not depend on them.",
      );
    }
  }
  findings.mail = mail.mail;
  findings.addresses = [...web.map((w) => w.out), ...(mail.address ? [mail.address.out] : [])];

  if (web.length > 0) {
    caveats.push(
      `DNS records are set by whoever controls ${registrable}. They can point a name at an address whose operator ` +
        `has never heard of it. Before reporting a hosting network, check that the address really served what you saw.`,
    );
  }
  if (web.length === 0 && !failures.some((f) => f.step.startsWith("DNS A/AAAA"))) {
    caveats.push(`${host} does not currently resolve to any public address, so there is no hosting network to report.`);
  }

  // Order matters: the host can remove content today, the registrar can kill
  // the name, and the mail operator only matters for mail.
  const contacts: ContactOut[] = [];

  // Several addresses often lead to the same abuse desk. Say it once.
  const hosting = new Map<string, { contact: ContactOut; addresses: string[] }>();
  for (const address of web) {
    const contact = networkContact(address, "hosting_network_abuse", "", caveats);
    if (!contact) continue;
    const key = contactKey(contact);
    const existing = hosting.get(key);
    if (existing) existing.addresses.push(address.out.address);
    else hosting.set(key, { contact, addresses: [address.out.address] });
  }
  for (const { contact, addresses } of hosting.values()) {
    contact.report_here_for =
      `Whatever ${host} serves from ${addresses.join(", ")}: phishing pages, malware, or attack traffic. ` +
      `The network operator can take the server offline.`;
    contacts.push(contact);
  }

  if (domain) {
    const contact = registrarContact(domain, caveats);
    if (contact && target.hostingSuffix) {
      // The registered domain belongs to a platform, not to whoever is abusing a name under it.
      contact.confidence = "low";
      contact.report_here_for = `Last resort. This is the registrar of ${registrable}, the platform's own domain.`;
      contact.confidence_note =
        `${host} is a customer name under ${target.hostingSuffix}. No registrar will suspend a platform's domain ` +
        `over one customer. Use the platform's own abuse process, which registration data does not list.`;
    }
    if (contact) contacts.push(contact);
  }

  if (mail.address) {
    const contact = networkContact(
      mail.address,
      "mail_network_abuse",
      `Mail handled for ${registrable} by ${mail.address.out.hostname ?? "its MX"}` +
        (mail.mail?.provider ? ` (${mail.mail.provider})` : "") +
        `. This is where the domain receives mail. It is not proof of where a given message was sent from.`,
      caveats,
    );
    if (contact && !hosting.has(contactKey(contact))) contacts.push(contact);
  }
  findings.contacts = contacts;
}

async function blameIp(ip: ParsedIp, deps: Deps, signal: AbortSignal, findings: Findings): Promise<void> {
  const address = await describeAddress(ip, "queried", undefined, deps, signal, findings.failed_lookups);
  findings.addresses = [address.out];
  const contact = networkContact(
    address,
    "network_abuse",
    `Traffic from ${ip.address}: scans, login attempts, spam, or content hosted there. The operator knows which ` +
      `customer had the address at a given time. Include timestamps with a timezone.`,
    findings.caveats,
  );
  if (contact) findings.contacts = [contact];
  findings.caveats.push(
    "An IP address identifies a network, not a person. It may be a shared host, a VPN exit, or a compromised " +
      "machine whose owner has no idea. Report the behaviour and let the operator work out who.",
  );
}

/**
 * Names in a registry record are whatever the registrant typed. One that mixes
 * Latin letters with lookalikes from another alphabet reads as a name it is
 * not, and the reader should know before they address a complaint to it.
 */
function lookalikeNames(findings: Findings): string[] {
  const names = new Set<string>();
  for (const contact of findings.contacts) if (contact.organization) names.add(contact.organization);
  for (const address of findings.addresses) {
    if (address.network?.organization) names.add(address.network.organization);
    if (address.network?.name) names.add(address.network.name);
  }
  if (findings.domain?.registrar) names.add(findings.domain.registrar);
  if (findings.domain?.registrant?.organization) names.add(findings.domain.registrant.organization);
  const out: string[] = [];
  for (const name of names) {
    const scripts = scriptsIn(name);
    const skeleton = latinSkeleton(name);
    if (scripts.length < 2 || !scripts.includes("Latin") || skeleton === name.toLowerCase()) continue;
    out.push(
      `The name "${name}" in the registry record mixes Latin letters with ` +
        `${scripts.filter((script) => script !== "Latin").join(" and ")} ones. Read quickly it looks like "${skeleton}". ` +
        `It is whatever the registrant typed, and it may not be who it resembles.`,
    );
  }
  return out;
}

/**
 * The whole lookup. Never throws for a lookup that merely failed: partial
 * results come back with the failures listed. Throws UserError only when the
 * input itself cannot be looked up.
 */
export async function whoToBlame(rawInput: string, deps: Deps, callerSignal?: AbortSignal): Promise<Findings> {
  const target = normalizeTarget(rawInput);
  const budget = AbortSignal.timeout(OVERALL_BUDGET_MS);
  const signal = callerSignal ? AbortSignal.any([callerSignal, budget]) : budget;

  const findings: Findings = {
    query: {
      input: target.input,
      input_kind: target.inputKind,
      looked_up: target.ip?.address ?? target.host ?? "",
      ...(target.registrableDomain ? { registrable_domain: target.registrableDomain } : {}),
      notes: target.notes,
    },
    contacts: [],
    domain: null,
    addresses: [],
    mail: null,
    caveats: [],
    failed_lookups: [],
    retrieved_at: new Date((deps.now ?? Date.now)()).toISOString(),
  };

  if (target.kind === "ip" && target.ip) await blameIp(target.ip, deps, signal, findings);
  else await blameDomain(target, deps, signal, findings);

  findings.caveats.push(...lookalikeNames(findings));
  findings.caveats = [...new Set(findings.caveats)];
  return findings;
}
