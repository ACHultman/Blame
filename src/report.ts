import { whoToBlame, type Deps } from "./blame.js";
import { UserError } from "./errors.js";
import { analyzeHeaders } from "./headers.js";
import { parseIp } from "./ip.js";
import type { ContactOut, Findings, Report } from "./schema.js";

export type IncidentType = "phishing" | "malware" | "spam" | "scanning" | "brute_force" | "other";

export interface ReportInput {
  target: string;
  incident_type: IncidentType;
  summary: string;
  evidence: {
    urls?: string[] | undefined;
    observed_at?: string[] | undefined;
    source_ips?: string[] | undefined;
    email_headers?: string | undefined;
    log_excerpt?: string | undefined;
  };
  reporter?:
    | {
        name?: string | undefined;
        organization?: string | undefined;
        email?: string | undefined;
      }
    | undefined;
  send_to?: "auto" | "hosting" | "registrar" | "mail" | undefined;
  /**
   * Also defang IP addresses and the registry URLs cited as sources, not only
   * the evidence URLs. The web app sets this: its draft is pasted straight
   * into a mail client, where anything that looks like an address becomes a
   * link. Evidence quoted verbatim (headers, log lines) is never altered.
   */
  defang_addresses?: boolean | undefined;
}

const INCIDENT: Record<IncidentType, { label: string; ask: string }> = {
  phishing: {
    label: "phishing content",
    ask: "Please review the evidence and, if it violates your terms, remove the content or suspend the service.",
  },
  malware: {
    label: "malware distribution",
    ask: "Please review the evidence and, if it violates your terms, remove the files or suspend the service.",
  },
  spam: {
    label: "unsolicited bulk email",
    ask: "Please review the evidence and take action against the sending account under your acceptable use policy.",
  },
  scanning: {
    label: "unauthorized port scanning",
    ask: "Please identify the customer or host responsible and stop the traffic. The host may be compromised.",
  },
  brute_force: {
    label: "repeated unauthorized login attempts",
    ask: "Please identify the customer or host responsible and stop the traffic. The host may be compromised.",
  },
  other: {
    label: "abusive activity",
    ask: "Please review the evidence and take whatever action your acceptable use policy calls for.",
  },
};

const RELATIONSHIP: Record<ContactOut["role"], string> = {
  hosting_network_abuse: "the operator of the network hosting it",
  network_abuse: "the operator of the network that address belongs to",
  mail_network_abuse: "the operator of the network handling its mail",
  registrar_abuse: "the registrar of the domain",
};

/**
 * Makes an indicator unclickable so mail filters and humans both survive it.
 * Evidence often arrives already defanged, in whole or in part, so the common
 * spellings are undone first. Defanging twice gives the same text as once.
 */
export function defang(text: string): string {
  return text
    .replace(/^h(xx|\*\*)p/i, "http")
    .replace(/\[:\/\/\]/g, "://")
    .replace(/\[:\]/g, ":")
    .replace(/[[({](\.|dot)[\])}]/gi, ".")
    .replace(/^http/i, "hxxp")
    .replace(/:\/\//g, "[://]")
    .replace(/\./g, "[.]");
}

/** 8[.]8[.]8[.]8 and 2606[:]4700[:][:]1111. Anything that is not an address goes through defang(). */
export function defangAddress(text: string): string {
  const ip = parseIp(text.trim());
  if (!ip) return defang(text);
  return ip.version === 4 ? ip.address.replace(/\./g, "[.]") : ip.address.replace(/:/g, "[:]");
}

/** Every address and URL in a sentence this module wrote itself, defanged in place. */
function defangWithin(line: string): string {
  return line
    .split(/(\s+)/)
    .map((word) => {
      const core = /^([("]*)(.*?)([)",.]*)$/.exec(word);
      const [, lead = "", body = "", trail = ""] = core ?? [];
      if (/^https?:\/\//i.test(body)) return `${lead}${defang(body)}${trail}`;
      const slash = body.indexOf("/");
      const host = slash >= 0 ? body.slice(0, slash) : body;
      if (parseIp(host)) return `${lead}${defangAddress(host)}${slash >= 0 ? body.slice(slash) : ""}${trail}`;
      return word;
    })
    .join("");
}

function clean(items: string[] | undefined): string[] {
  return [...new Set((items ?? []).map((s) => s.trim()).filter((s) => s !== ""))];
}

/** A timestamp an abuse desk can act on parses as a date and says which timezone. */
function timestampProblem(text: string): string | null {
  if (Number.isNaN(Date.parse(text))) {
    return `"${text}" is not a timestamp I can parse. Use ISO 8601, for example 2026-03-01T14:05:00Z.`;
  }
  if (!/(Z|[+-]\d{2}:?\d{2}|\b(UTC|GMT)\b)\s*$/i.test(text)) {
    return `"${text}" has no timezone. Operators match reports against logs kept in UTC. Add an offset or "Z".`;
  }
  return null;
}

function pickRecipient(findings: Findings, sendTo: ReportInput["send_to"]): ContactOut | undefined {
  const byRole = (role: ContactOut["role"]) => findings.contacts.find((c) => c.role === role);
  switch (sendTo) {
    case "registrar":
      return byRole("registrar_abuse");
    case "mail":
      return byRole("mail_network_abuse");
    case "hosting":
      return byRole("hosting_network_abuse") ?? byRole("network_abuse");
    default:
      // who_to_blame already orders contacts by who can act fastest.
      return findings.contacts[0];
  }
}

function provenance(findings: Findings, recipient: ContactOut | undefined): string[] {
  const lines: string[] = [];
  for (const address of findings.addresses) {
    if (!address.network) continue;
    if (recipient && recipient.role !== "registrar_abuse" && address.network.source !== recipient.source) continue;
    const n = address.network;
    const block = n.cidrs[0] ?? n.range ?? "an address block";
    const name = n.name ? ` (${n.name})` : "";
    const owner = n.organization ? `, registered to ${n.organization}` : "";
    lines.push(`- ${address.address} is in ${block}${name}${owner} (source: ${n.source})`);
    if (address.asn) {
      lines.push(
        `- That range is announced by AS${address.asn.number}${address.asn.name ? `, ${address.asn.name}` : ""} (source: ${address.asn.source})`,
      );
    }
  }
  if (findings.domain?.registrar && (!recipient || recipient.role === "registrar_abuse")) {
    const id = findings.domain.registrar_iana_id ? ` (IANA ID ${findings.domain.registrar_iana_id})` : "";
    lines.push(
      `- ${defang(findings.domain.name)} is registered through ${findings.domain.registrar}${id} (source: ${findings.domain.sources[0] ?? "RDAP"})`,
    );
  }
  lines.push(`- Registration data retrieved ${findings.retrieved_at}.`);
  return lines;
}

/**
 * Builds an abuse report from the user's evidence and a fresh (or cached)
 * lookup. It arranges what it is given. It does not add facts about the
 * incident, and it does not send anything.
 */
export async function draftAbuseReport(input: ReportInput, deps: Deps, signal?: AbortSignal): Promise<Report> {
  const urls = clean(input.evidence.urls);
  const observedAt = clean(input.evidence.observed_at);
  const sourceIps = clean(input.evidence.source_ips);
  const emailHeaders = input.evidence.email_headers?.trim() ?? "";
  const logExcerpt = input.evidence.log_excerpt?.trim() ?? "";
  const summary = input.summary.trim();

  if (urls.length + observedAt.length + sourceIps.length === 0 && emailHeaders === "" && logExcerpt === "") {
    throw new UserError(
      "I will not draft a report with no evidence. Abuse desks discard those, and they should. Provide at least " +
        "one of: the URLs involved, full email headers, a log excerpt, source IPs, or timestamps. If the user has " +
        "not shared any yet, ask them for it.",
    );
  }

  const warnings: string[] = [];
  let lookupTarget = input.target;
  let headerOriginNote: string | null = null;

  // For spam the domain in the From line is a distraction. If we have headers,
  // address the report to whoever runs the address that actually sent it.
  if (input.incident_type === "spam" && emailHeaders !== "") {
    try {
      const analysis = analyzeHeaders(emailHeaders);
      if (analysis.origin) {
        lookupTarget = analysis.origin.ip;
        headerOriginNote =
          `- The supplied headers show the message was delivered from ${analysis.origin.ip} ` +
          `(basis: ${analysis.origin.basis.replace(/_/g, " ")}, confidence: ${analysis.origin.confidence}).`;
        if (analysis.origin.confidence !== "high") {
          warnings.push(
            `The sending address ${analysis.origin.ip} was inferred from the Received chain with ` +
              `${analysis.origin.confidence} confidence. Read the header analysis (parse_email_headers) before sending: it shows the reasoning.`,
          );
        }
      }
    } catch {
      warnings.push("The email headers could not be parsed, so the report is addressed based on the target alone.");
    }
  } else if (input.incident_type === "spam") {
    warnings.push(
      "No email headers were supplied. This report is addressed using the target alone, which for spam is usually " +
        "the wrong party: the From domain is forgeable. Add the full headers to find the network that sent it.",
    );
  }

  const findings = await whoToBlame(lookupTarget, deps, signal);
  const isIpTarget = findings.addresses[0]?.role === "queried";
  if ((input.incident_type === "scanning" || input.incident_type === "brute_force") && !isIpTarget) {
    warnings.push(
      "Scans and login attempts come from IP addresses, not domains. Use the source IP from your logs as the target.",
    );
  }

  const recipient = pickRecipient(findings, input.send_to);
  if (!recipient) {
    warnings.push(
      findings.contacts.length === 0
        ? "No abuse contact could be found, so this draft has no recipient. " +
            (findings.failed_lookups[0] ? `First failure: ${findings.failed_lookups[0].reason}` : "")
        : `No ${input.send_to ?? "matching"} contact was found for this target. Other recipients are listed below.`,
    );
  } else {
    if (recipient.emails.length === 0) {
      warnings.push(
        "The registry record lists no abuse mailbox for this recipient." +
          (recipient.urls.length > 0 ? ` It lists a web form instead: ${recipient.urls.join(", ")}` : ""),
      );
    }
    if (recipient.confidence !== "high" && recipient.confidence_note) warnings.push(recipient.confidence_note);
    // Operators sometimes say "use this form instead" in a registry remark.
    for (const address of findings.addresses) {
      if (address.network?.source !== recipient.source) continue;
      for (const remark of address.network.registry_remarks) {
        warnings.push(`The registry record for this network carries a remark about abuse reports: "${remark}"`);
      }
    }
  }

  for (const stamp of observedAt) {
    const problem = timestampProblem(stamp);
    if (problem) warnings.push(problem);
  }
  if (observedAt.length === 0) {
    warnings.push("No timestamps given. Operators reassign addresses, so a report without times is hard to act on.");
  }

  const reporter = input.reporter ?? {};
  const signature = [
    reporter.name?.trim() || "[your name]",
    reporter.organization?.trim() || null,
    reporter.email?.trim() || "[your contact email]",
  ].filter((line): line is string => line !== null);
  if (!reporter.name?.trim() || !reporter.email?.trim()) {
    warnings.push("Replace the bracketed placeholders in the signature. Anonymous reports get less attention.");
  }
  warnings.push("Read it before you send it. This tool drafts. It does not send, and it has not verified your evidence.");

  const incident = INCIDENT[input.incident_type];
  const all = input.defang_addresses === true;
  const address = (text: string): string => (all ? defangAddress(text) : text);
  const sentence = (text: string): string => (all ? defangWithin(text) : text);
  const shownTarget = findings.addresses[0]?.role === "queried" ? address(findings.query.looked_up) : defang(findings.query.looked_up);
  const originalTarget = lookupTarget === input.target ? null : defang(input.target.trim());

  const body: string[] = ["Hello,", ""];
  const addressedTo = recipient
    ? ` Public registration data lists ${recipient.organization ?? "your organisation"} as ${RELATIONSHIP[recipient.role]}, which is why I am writing to you.`
    : "";
  body.push(
    `I am reporting ${incident.label} involving ${shownTarget}${originalTarget ? ` (in connection with ${originalTarget})` : ""}.${addressedTo}`,
    ...(all ? ["", "Addresses and URLs in this message are defanged: read hxxp as http and remove the square brackets."] : []),
    "",
    "What happened",
    summary,
    "",
    "Evidence",
  );
  if (urls.length > 0) {
    body.push(
      all
        ? "URLs:"
        : "URLs (defanged: read hxxp as http and remove the square brackets):",
    );
    // The same URL pasted once live and once defanged is still one URL.
    for (const url of new Set(urls.map(defang))) body.push(`  ${url}`);
  }
  if (sourceIps.length > 0) {
    body.push("Source addresses:");
    for (const ip of sourceIps) body.push(`  ${address(ip)}`);
  }
  if (observedAt.length > 0) {
    body.push("Observed at:");
    for (const stamp of observedAt) body.push(`  ${stamp}`);
  }
  if (emailHeaders !== "") {
    body.push(
      all ? "Full email headers (verbatim, not defanged):" : "Full email headers:",
      "----- BEGIN HEADERS -----",
      emailHeaders,
      "----- END HEADERS -----",
    );
  }
  if (logExcerpt !== "") {
    body.push(all ? "Log excerpt (verbatim, not defanged):" : "Log excerpt:", "----- BEGIN LOG -----", logExcerpt, "----- END LOG -----");
  }
  body.push("", "How this recipient was identified");
  if (headerOriginNote) body.push(sentence(headerOriginNote));
  body.push(...provenance(findings, recipient).map(sentence));
  body.push("", "Requested action", `${incident.ask} I can provide more detail on request.`, "", "Regards,", ...signature);

  const others = findings.contacts
    .filter((c) => c !== recipient && c.emails.length > 0)
    .map((c) => ({
      ...(c.organization ? { organization: c.organization } : {}),
      emails: c.emails,
      when_to_use: c.report_here_for,
    }));

  return {
    to: recipient?.emails ?? [],
    recipient: recipient
      ? {
          ...(recipient.organization ? { organization: recipient.organization } : {}),
          role: recipient.role,
          confidence: recipient.confidence,
          source: recipient.source,
          web_forms: recipient.urls,
        }
      : null,
    other_recipients: others,
    subject: `Abuse report: ${incident.label} involving ${shownTarget}`,
    body: body.join("\n"),
    warnings,
  };
}
