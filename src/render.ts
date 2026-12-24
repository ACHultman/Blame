import type { ContactOut, Findings, HeaderAnalysis, Report } from "./schema.js";

const ROLE_LABEL: Record<ContactOut["role"], string> = {
  hosting_network_abuse: "Hosting network",
  registrar_abuse: "Registrar",
  mail_network_abuse: "Mail network",
  network_abuse: "Network operator",
};

function day(iso: string | undefined): string | undefined {
  return iso?.slice(0, 10);
}

function sourceLabel(source: string): string {
  try {
    return new URL(source).hostname;
  } catch {
    return source;
  }
}

/** The human-readable half of a who_to_blame result. */
export function renderFindings(f: Findings): string {
  const lines: string[] = [];
  const subject =
    f.query.input === f.query.looked_up ? f.query.looked_up : `${f.query.looked_up} (from ${f.query.input_kind} input)`;
  lines.push(`Who to blame for ${subject}`, "");

  for (const note of f.query.notes) lines.push(`Note: ${note}`);
  if (f.query.notes.length > 0) lines.push("");

  if (f.contacts.length === 0) {
    lines.push("No abuse contact found. See what failed below.", "");
  } else {
    lines.push("Report to:");
    f.contacts.forEach((c, i) => {
      const reach = [...c.emails, ...c.urls, ...c.phones].join(", ");
      lines.push(`${i + 1}. ${ROLE_LABEL[c.role]}: ${c.organization ?? "unnamed"} <${reach || "no contact published"}>`);
      lines.push(`   For: ${c.report_here_for}`);
      lines.push(`   Confidence: ${c.confidence}${c.confidence_note ? `. ${c.confidence_note}` : ""}`);
      lines.push(`   Source: ${c.source}`);
    });
    lines.push("");
  }

  if (f.domain) {
    const d = f.domain;
    lines.push(`Domain: ${d.name}`);
    const registrar = d.registrar
      ? `${d.registrar}${d.registrar_iana_id ? ` (IANA ID ${d.registrar_iana_id})` : ""}`
      : "not stated";
    lines.push(`  Registrar: ${registrar}`);
    const dates = [
      d.registered ? `registered ${day(d.registered)}` : null,
      d.expires ? `expires ${day(d.expires)}` : null,
    ].filter(Boolean);
    if (dates.length > 0) lines.push(`  Dates: ${dates.join(", ")}`);
    if (d.registrant) {
      const who = [d.registrant.name, d.registrant.organization]
        .filter((part) => part && !/redacted/i.test(part))
        .join(", ");
      const shown = d.registrant.individual ? "a private individual (name not repeated here)" : who || "not stated";
      lines.push(`  Registrant: ${d.registrant.redacted ? `redacted${who ? `, listed as "${who}"` : ""}` : shown}`);
    } else {
      lines.push("  Registrant: not returned");
    }
    if (d.nameservers.length > 0) lines.push(`  Nameservers: ${d.nameservers.slice(0, 4).join(", ")}`);
    if (d.status.length > 0) lines.push(`  Status: ${d.status.join(", ")}`);
    lines.push(`  Source: ${d.sources.join(", ")}`, "");
  }

  if (f.addresses.length > 0) {
    lines.push("Addresses:");
    for (const a of f.addresses) {
      const where = a.hostname && a.role !== "queried" ? ` (${a.role}, ${a.hostname})` : "";
      lines.push(`  ${a.address}${where}`);
      if (a.network) {
        const n = a.network;
        const block = n.cidrs[0] ?? n.range ?? "unknown range";
        const owner = [n.organization, n.name && n.name !== n.organization ? n.name : null, n.country]
          .filter(Boolean)
          .join(", ");
        lines.push(`    Network: ${block}, ${owner || "owner not stated"} [${sourceLabel(n.source)}]`);
        for (const remark of n.registry_remarks) lines.push(`    Registry remark: ${remark}`);
      } else {
        lines.push("    Network: lookup failed");
      }
      if (a.asn) {
        const prefix = a.asn.announced_prefix ? `, announces ${a.asn.announced_prefix}` : "";
        lines.push(`    ASN: AS${a.asn.number}${a.asn.name ? ` ${a.asn.name}` : ""}${prefix} [${sourceLabel(a.asn.source)}]`);
      }
    }
    lines.push("");
  }

  if (f.mail) {
    if (f.mail.null_mx) {
      lines.push("Mail: null MX. This domain declares that it accepts no mail.", "");
    } else if (f.mail.mx.length === 0) {
      lines.push("Mail: no MX records.", "");
    } else {
      const mx = f.mail.mx.map((m) => `${m.host} (${m.priority})`).join(", ");
      lines.push(`Mail: ${f.mail.provider ? `${f.mail.provider}. ` : ""}MX ${mx}`, "");
    }
  }

  if (f.caveats.length > 0) {
    lines.push("Caveats:");
    for (const c of f.caveats) lines.push(`- ${c}`);
    lines.push("");
  }
  if (f.failed_lookups.length > 0) {
    lines.push("Lookups that failed:");
    for (const fl of f.failed_lookups) lines.push(`- ${fl.step}: ${fl.reason}`);
    lines.push("");
  }

  lines.push(`Retrieved ${f.retrieved_at}. Registration data only. Nothing was sent to the target.`);
  return lines.join("\n");
}

export function renderHeaderAnalysis(a: HeaderAnalysis): string {
  const lines: string[] = [];
  if (a.origin) {
    lines.push(`Likely origin: ${a.origin.ip} (confidence: ${a.origin.confidence})`, `  ${a.origin.explanation}`);
    if (a.origin.reasoning.length > 0) {
      lines.push("  How I got there:");
      a.origin.reasoning.forEach((step, i) => lines.push(`  ${i + 1}. ${step}`));
    }
    for (const other of a.origin.alternatives) lines.push(`  Or ${other.ip}, ${other.condition}.`);
  } else {
    lines.push("Likely origin: could not determine a public sending address from these headers.");
  }
  lines.push("", "Received chain, newest first:");
  if (a.hops.length === 0) lines.push("  (no Received headers found)");
  let divided = false;
  for (const hop of a.hops) {
    if (hop.trust === "claimed" && !divided && hop.index > 0) {
      lines.push("  -- hand-off. Lines below were written before it and can be fabricated. --");
      divided = true;
    }
    const from = [hop.from_host, hop.from_ip ? `[${hop.from_ip}]` : null].filter(Boolean).join(" ") || "unknown";
    const scope = hop.ip_scope === "private" ? " (private address)" : "";
    lines.push(`  ${hop.index}. from ${from}${scope} by ${hop.by_host ?? "unknown"}${hop.timestamp ? ` at ${hop.timestamp}` : ""}`);
  }
  const claimed = Object.entries(a.claimed).filter(([, v]) => (Array.isArray(v) ? v.length > 0 : Boolean(v)));
  if (claimed.length > 0) {
    lines.push("", "What the message claims (sender-controlled, unverified):");
    for (const [key, value] of claimed) lines.push(`  ${key}: ${Array.isArray(value) ? value.join(", ") : value}`);
  }
  const auth = (["spf", "dkim", "dmarc"] as const).filter((key) => Boolean(a.authentication[key]));
  if (auth.length > 0) {
    lines.push(
      "",
      a.authentication.written_by_receiver === false
        ? "Authentication results found in the headers (not provably written by the receiver):"
        : "Authentication results recorded by the receiver:",
    );
    for (const key of auth) lines.push(`  ${key}: ${a.authentication[key] ?? ""}`);
    if (a.authentication.note) lines.push(`  ${a.authentication.note}`);
  }
  if (a.warnings.length > 0) {
    lines.push("", "Worth a second look:");
    for (const w of a.warnings) lines.push(`- ${w}`);
  }
  if (a.caveats.length > 0) {
    lines.push("", "Caveats:");
    for (const c of a.caveats) lines.push(`- ${c}`);
  }
  lines.push("", `Next: ${a.next_step}`);
  return lines.join("\n");
}

export function renderReport(r: Report): string {
  const lines: string[] = [];
  lines.push(`To: ${r.to.length > 0 ? r.to.join(", ") : "(no abuse mailbox found, see warnings)"}`);
  lines.push(`Subject: ${r.subject}`, "", r.body);
  if (r.other_recipients.length > 0) {
    lines.push("", "---", "Also worth a separate report:");
    for (const o of r.other_recipients) {
      lines.push(`- ${o.organization ?? "unnamed"} <${o.emails.join(", ")}>: ${o.when_to_use}`);
    }
  }
  if (r.warnings.length > 0) {
    lines.push("", "---", "Before sending:");
    for (const w of r.warnings) lines.push(`- ${w}`);
  }
  return lines.join("\n");
}
