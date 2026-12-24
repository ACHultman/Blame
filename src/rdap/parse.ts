import { visible } from "../text.js";
/**
 * RDAP responses (RFC 9083) are JSON, which is the good news. The contact
 * details inside them are jCard (RFC 7095), which is vCard rewritten as nested
 * arrays, and every registry fills it in a little differently. This module
 * turns both into plain records and never trusts a field to be present.
 */

export interface Contact {
  roles: string[];
  handle?: string;
  /** jCard KIND as the registry gave it: "individual", "group", "org". Often absent, sometimes wrong. */
  kind?: string;
  name?: string;
  organization?: string;
  emails: string[];
  phones: string[];
  /** RFC 8605 contact-uri: some operators publish a web form instead of a mailbox. */
  urls: string[];
}

export interface DomainRecord {
  name: string;
  handle?: string;
  status: string[];
  registered?: string;
  expires?: string;
  nameservers: string[];
  registrar?: {
    name?: string;
    ianaId?: string;
    abuse?: Contact;
  };
  /** The registrar's own RDAP record for this domain, if the registry links to it. */
  registrarRdapUrl?: string;
  registrant?: {
    name?: string;
    organization?: string;
    /** jCard KIND, when the server states one. */
    kind?: string;
    emails: string[];
    /** True when the registrant fields are blank, withheld, or a privacy service. */
    redacted: boolean;
  };
  /** Field names the server says it removed, per RFC 9537. */
  redactedFields: string[];
}

export interface NetworkRecord {
  handle?: string;
  name?: string;
  startAddress?: string;
  endAddress?: string;
  cidrs: string[];
  type?: string;
  country?: string;
  /** The organisation the range is registered to. Absent when the registrant is a private person. */
  organization?: string;
  /** True when the registry says the registrant is an individual. Their name is not carried any further. */
  registrantIsIndividual?: boolean;
  abuseContacts: Contact[];
  /** Technical, NOC or admin contacts. Only useful when no abuse contact exists. */
  otherContacts: Contact[];
  /** Free-text registry remarks that mention abuse. Operators hide instructions here. */
  abuseRemarks: string[];
  /** Origin AS numbers, where the registry volunteers them (ARIN, NIC.br). */
  originAsns: number[];
  port43?: string;
}

type Json = Record<string, unknown>;

// Deliberately narrower than RFC 5322. These addresses end up in mailto: links
// and in the To line of a report, and a record that says
// "abuse@example.net?bcc=someone" is not offering an address.
const EMAIL = /^[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/i;
const PRIVACY_WORDS =
  /redacted|privacy|private|withheld|whoisguard|proxy|protect|not disclosed|data protected|statutory masking|gdpr masked|contact privacy|domains by proxy|anonymi[sz]/i;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Longest single value taken from a record. Real ones are a line or two. */
const MAX_VALUE = 1_000;

/**
 * Every string that leaves this file comes through here. A registry record is
 * text typed by whoever registered the thing, so hidden characters are made
 * visible and length is bounded before anyone reads it.
 */
function str(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : visible(trimmed, { maxLength: MAX_VALUE });
}

function strings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map(str).filter((s): s is string => s !== undefined);
}

function objects(value: unknown): Json[] {
  return Array.isArray(value) ? value.filter(isObject) : [];
}

function unique<T>(items: T[]): T[] {
  return [...new Set(items)];
}

function parseJCard(vcardArray: unknown): Omit<Contact, "roles" | "handle"> {
  const contact: Omit<Contact, "roles" | "handle"> = { emails: [], phones: [], urls: [] };
  if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) return contact;

  for (const property of vcardArray[1] as unknown[]) {
    if (!Array.isArray(property) || property.length < 4) continue;
    const [name, params, , value] = property as [unknown, unknown, unknown, unknown];
    const types = isObject(params) ? ([] as unknown[]).concat(params["type"] ?? []) : [];

    switch (name) {
      case "kind": {
        const kind = str(value)?.toLowerCase();
        if (kind) contact.kind = kind;
        break;
      }
      case "fn": {
        const fn = str(value);
        if (fn) contact.name = fn;
        break;
      }
      case "org": {
        // Either a string or [organisation, unit, ...].
        const org = str(Array.isArray(value) ? value[0] : value);
        if (org) contact.organization = org;
        break;
      }
      case "email": {
        const email = str(value)?.replace(/^mailto:/i, "").toLowerCase();
        if (email && EMAIL.test(email)) contact.emails.push(email);
        break;
      }
      case "tel": {
        if (types.includes("fax")) break;
        const tel = str(value)?.replace(/^tel:/i, "");
        if (tel) contact.phones.push(tel);
        break;
      }
      case "contact-uri": {
        const uri = str(value);
        if (uri && /^https:\/\//i.test(uri)) contact.urls.push(uri);
        else if (uri && /^mailto:/i.test(uri) && EMAIL.test(uri.slice(7))) contact.emails.push(uri.slice(7).toLowerCase());
        break;
      }
    }
  }
  contact.emails = unique(contact.emails);
  contact.phones = unique(contact.phones);
  contact.urls = unique(contact.urls);
  return contact;
}

interface WalkedEntity {
  raw: Json;
  contact: Contact;
  depth: number;
}

/** Flattens the entity tree. Registries nest abuse contacts at various depths. */
function walkEntities(entities: unknown, depth = 0, out: WalkedEntity[] = []): WalkedEntity[] {
  if (depth > 3) return out;
  for (const raw of objects(entities)) {
    const handle = str(raw["handle"]);
    const contact: Contact = {
      roles: strings(raw["roles"]).map((r) => r.toLowerCase()),
      ...(handle ? { handle } : {}),
      ...parseJCard(raw["vcardArray"]),
    };
    out.push({ raw, contact, depth });
    walkEntities(raw["entities"], depth + 1, out);
  }
  return out;
}

function dedupeContacts(contacts: Contact[]): Contact[] {
  const seen = new Set<string>();
  return contacts.filter((c) => {
    const key = `${c.emails.join(",")}|${c.urls.join(",")}|${c.name ?? ""}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function eventDate(data: Json, action: string): string | undefined {
  for (const event of objects(data["events"])) {
    if (event["eventAction"] === action) return str(event["eventDate"]);
  }
  return undefined;
}

function link(data: Json, rel: string): string | undefined {
  for (const l of objects(data["links"])) {
    if (l["rel"] === rel && l["type"] !== "text/html") {
      const href = str(l["href"]);
      if (href) return href;
    }
  }
  return undefined;
}

function redactedFieldNames(data: Json): string[] {
  const names: string[] = [];
  for (const item of objects(data["redacted"])) {
    const name = item["name"];
    const label = isObject(name) ? (str(name["type"]) ?? str(name["description"])) : undefined;
    if (label) names.push(label);
  }
  return unique(names);
}

export function looksLikeDomain(data: unknown): data is Json {
  return isObject(data) && data["objectClassName"] === "domain";
}

export function looksLikeNetwork(data: unknown): data is Json {
  return isObject(data) && data["objectClassName"] === "ip network";
}

export function parseDomain(data: Json): DomainRecord {
  const entities = walkEntities(data["entities"]);
  const record: DomainRecord = {
    name: (str(data["ldhName"]) ?? "").toLowerCase().replace(/\.$/, ""),
    status: strings(data["status"]),
    nameservers: unique(
      objects(data["nameservers"])
        .map((ns) => str(ns["ldhName"])?.toLowerCase().replace(/\.$/, ""))
        .filter((ns): ns is string => ns !== undefined),
    ),
    redactedFields: redactedFieldNames(data),
  };
  const handle = str(data["handle"]);
  if (handle) record.handle = handle;
  const registered = eventDate(data, "registration");
  if (registered) record.registered = registered;
  const expires = eventDate(data, "expiration");
  if (expires) record.expires = expires;

  const registrar = entities.find((e) => e.contact.roles.includes("registrar"));
  if (registrar) {
    const ianaId = objects(registrar.raw["publicIds"]).find((id) => /iana registrar id/i.test(str(id["type"]) ?? ""));
    // The abuse contact is normally nested inside the registrar entity. Some
    // servers put the abuse role on the registrar entity itself.
    const nested = walkEntities(registrar.raw["entities"]).find((e) => e.contact.roles.includes("abuse"));
    const abuse = nested?.contact ?? (registrar.contact.roles.includes("abuse") ? registrar.contact : undefined);
    const name = registrar.contact.name ?? registrar.contact.organization;
    const id = str(ianaId?.["identifier"]);
    record.registrar = {
      ...(name ? { name } : {}),
      ...(id ? { ianaId: id } : {}),
      ...(abuse && (abuse.emails.length > 0 || abuse.phones.length > 0 || abuse.urls.length > 0) ? { abuse } : {}),
    };
  }

  const related = link(data, "related");
  if (related) record.registrarRdapUrl = related;

  const registrant = entities.find((e) => e.contact.roles.includes("registrant"));
  if (registrant) {
    const { name, organization, emails, kind } = registrant.contact;
    const remarkTitles = objects(registrant.raw["remarks"]).map((r) => str(r["title"]) ?? "");
    const redacted =
      (!name && !organization) ||
      PRIVACY_WORDS.test(`${name ?? ""} ${organization ?? ""}`) ||
      remarkTitles.some((t) => /redact/i.test(t)) ||
      record.redactedFields.some((f) => /registrant (name|org|email)/i.test(f));
    record.registrant = {
      ...(name ? { name } : {}),
      ...(organization ? { organization } : {}),
      ...(kind ? { kind } : {}),
      emails,
      redacted,
    };
  }

  return record;
}

export function parseNetwork(data: Json): NetworkRecord {
  const entities = walkEntities(data["entities"]);
  const byDepth = [...entities].sort((a, b) => a.depth - b.depth);

  const abuseContacts = dedupeContacts(
    byDepth
      .filter((e) => e.contact.roles.includes("abuse"))
      .map((e) => e.contact)
      .filter((c) => c.emails.length > 0 || c.urls.length > 0),
  );
  const otherContacts = dedupeContacts(
    byDepth
      .filter((e) => !e.contact.roles.includes("abuse"))
      .filter((e) => e.contact.roles.some((r) => r === "technical" || r === "noc" || r === "administrative"))
      .map((e) => e.contact)
      .filter((c) => c.emails.length > 0),
  );

  const cidrs = objects(data["cidr0_cidrs"])
    .map((c) => {
      const prefix = str(c["v4prefix"]) ?? str(c["v6prefix"]);
      const length = Number(c["length"]);
      return prefix && Number.isInteger(length) ? `${prefix}/${length}` : undefined;
    })
    .filter((c): c is string => c !== undefined);

  // Operators leave abuse instructions in free-text remarks, often split over
  // several lines with decorative rules in between. Keep each remark whole.
  const abuseRemarks = unique(
    [
      ...objects(data["remarks"]),
      ...entities.filter((e) => e.contact.roles.includes("abuse")).flatMap((e) => objects(e.raw["remarks"])),
    ]
      .map((remark) => {
        const lines = strings(remark["description"]).filter((line) => !/^[-=*_\s]+$/.test(line));
        // A line that names the destination stands on its own. Otherwise the
        // sentence was wrapped, so put it back together.
        const complete = lines.find((line) => /abuse/i.test(line) && /\s\S*(https?:\/\/|@)/.test(line));
        return (complete ?? lines.join(" ")).replace(/\s+/g, " ").trim();
      })
      .filter((text) => /abuse/i.test(text) && text.length <= 400),
  ).slice(0, 3);

  const arinOrigins: unknown[] = Array.isArray(data["arin_originas0_originautnums"])
    ? data["arin_originas0_originautnums"]
    : [];
  const originAsns = unique(
    [...arinOrigins, data["nicbr_autnum"]]
      .filter((v) => typeof v === "number" || typeof v === "string")
      .map((v) => Number(String(v).replace(/^AS/i, "")))
      .filter((n) => Number.isInteger(n) && n > 0),
  );

  const registrant = byDepth.find(
    (e) => e.contact.roles.includes("registrant") && (e.contact.name ?? e.contact.organization),
  );
  const personal = registrant?.contact.kind === "individual";
  const optional = {
    handle: str(data["handle"]),
    name: str(data["name"]),
    startAddress: str(data["startAddress"]),
    endAddress: str(data["endAddress"]),
    type: str(data["type"]),
    country: str(data["country"]),
    port43: str(data["port43"]),
    // A person's name is not an operator. Their organisation, if they gave one, is.
    organization: personal ? registrant.contact.organization : (registrant?.contact.name ?? registrant?.contact.organization),
    registrantIsIndividual: personal && !registrant.contact.organization ? true : undefined,
  };
  const present = Object.fromEntries(Object.entries(optional).filter(([, v]) => v !== undefined));

  return { ...present, cidrs, abuseContacts, otherContacts, abuseRemarks, originAsns };
}

// RFC 2142 mailbox names and the ones network operators actually use.
const ROLE_MAILBOXES = new Set([
  "abuse", "noc", "hostmaster", "postmaster", "webmaster", "security", "cert", "csirt", "soc", "admin", "administrator",
  "sysadmin", "ops", "operations", "netops", "network", "support", "helpdesk", "info", "contact", "ipadmin", "dns",
  "dnsadmin", "registry", "peering", "tech", "technical", "legal", "compliance", "trust", "takedown", "report", "spam",
  "phishing", "ripe", "arin", "apnic", "lacnic", "afrinic", "lir", "it",
]);

/** True when a mailbox is named for a job, not for a person: noc@, ip-admin@, abuse.reports@. */
export function isRoleMailbox(email: string): boolean {
  const local = email.slice(0, email.lastIndexOf("@")).toLowerCase();
  const tokens = local.split(/[._+-]/).filter((t) => t !== "");
  return ROLE_MAILBOXES.has(local) || tokens.some((t) => ROLE_MAILBOXES.has(t)) || ROLE_MAILBOXES.has(tokens.join(""));
}

/**
 * The part of a contact that is safe to repeat. A registry record can list a
 * named person, with their own email address and phone number, next to a role
 * desk. This tool finds operators and their abuse desks. It does not hand out
 * people.
 *
 * A contact the registry calls a group or an organisation passes through. One
 * it calls an individual, or does not classify and gives no organisation for,
 * keeps only mailboxes named for a role, and loses its phone numbers. Registries
 * do mislabel shared desks as individuals, which is why the mailbox name is
 * checked instead of dropping the contact outright.
 */
export function roleContactOnly(contact: Contact): { contact: Contact; withheld: boolean } {
  const organisational = contact.kind === "group" || contact.kind === "org" || (contact.kind === undefined && Boolean(contact.organization));
  if (organisational) return { contact, withheld: false };
  const emails = contact.emails.filter(isRoleMailbox);
  return {
    contact: { ...contact, emails, phones: [] },
    withheld: emails.length < contact.emails.length || contact.phones.length > 0,
  };
}
