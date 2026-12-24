import type { ContactOut, Findings, HeaderAnalysis } from "../../src/schema.js";
import { visible } from "../../src/text.js";

/**
 * Sentences. Everything here turns a result into plain words and nothing here
 * touches the DOM, so it is tested under Node like the rest of the logic.
 *
 * Every value taken from a registry record or a header goes through show()
 * first: hidden characters become visible and length is bounded.
 */

export const show = (text: string, maxLength = 300): string => visible(text, { maxLength });

const REGISTRIES: Record<string, string> = {
  "rdap.arin.net": "ARIN, the registry for North America",
  "rdap.db.ripe.net": "the RIPE NCC, the registry for Europe and the Middle East",
  "rdap.apnic.net": "APNIC, the registry for Asia and the Pacific",
  "rdap.lacnic.net": "LACNIC, the registry for Latin America",
  "rdap.afrinic.net": "AFRINIC, the registry for Africa",
};

export function hostOf(source: string): string {
  try {
    return new URL(source).host;
  } catch {
    return show(source, 80);
  }
}

export const ROLE: Record<ContactOut["role"], string> = {
  hosting_network_abuse: "Hosting network",
  registrar_abuse: "Registrar",
  mail_network_abuse: "Mail network",
  network_abuse: "Network operator",
};

const day = (iso: string | undefined): string | undefined => (iso && /^\d{4}-\d{2}-\d{2}/.test(iso) ? iso.slice(0, 10) : undefined);

/** Who runs this, in sentences a person outside the field can read. */
export function summarize(f: Findings): string[] {
  const out: string[] = [];
  const queried = f.addresses.find((a) => a.role === "queried");

  if (queried) {
    const n = queried.network;
    if (n) {
      const block = n.cidrs[0] ?? n.range;
      const registry = REGISTRIES[hostOf(n.source)] ?? hostOf(n.source);
      const owner = n.organization ? `registered to ${show(n.organization)}` : n.name ? `registered under the name ${show(n.name)}` : "with no owner named";
      out.push(
        `${queried.address} is in ${block ? `the block ${show(block, 80)}` : "a block"}, ${owner}` +
          `${n.country ? ` (${show(n.country, 8)})` : ""}, according to ${registry}.`,
      );
    } else {
      out.push(`I could not get the registry record for ${queried.address}.`);
    }
    if (queried.asn) {
      out.push(
        `On the internet it is announced by AS${queried.asn.number}${queried.asn.name ? `, ${show(queried.asn.name)}` : ""}. ` +
          `That is the network that actually carries its traffic.`,
      );
    }
    return out;
  }

  const host = f.query.looked_up;
  if (f.domain) {
    const d = f.domain;
    const since = day(d.registered);
    out.push(
      `${show(d.name)} is registered through ${d.registrar ? show(d.registrar) : "a registrar the registry does not name"}` +
        `${since ? `, and has been since ${since}` : ""}. The registrar can suspend the name. It does not host anything.`,
    );
    if (d.registrant?.individual) {
      out.push("The registrant looks like a private person. I do not repeat their name.");
    } else if (d.registrant?.organization && !d.registrant.redacted) {
      out.push(`The registrant is listed as ${show(d.registrant.organization)}.`);
    } else {
      out.push("Who registered it is withheld, which has been the norm since 2018 and means nothing by itself.");
    }
  }
  const web = f.addresses.filter((a) => a.role === "web");
  if (web.length > 0) {
    const owners = [...new Set(web.map((a) => a.network?.organization ?? a.network?.name).filter((o): o is string => Boolean(o)))];
    const asns = [...new Set(web.map((a) => a.asn?.number).filter((n): n is number => n !== undefined))];
    out.push(
      `${show(host)} currently points at ${web.map((a) => a.address).join(" and ")}` +
        (owners.length > 0 ? `, on the network of ${owners.map((o) => show(o)).join(" and ")}` : "") +
        (asns.length > 0 ? ` (${asns.map((n) => `AS${n}`).join(", ")})` : "") +
        ". That network can take the server offline.",
    );
  }
  if (f.mail) {
    if (f.mail.null_mx) out.push("It declares that it accepts no mail at all (a null MX).");
    else if (f.mail.mx[0]) {
      out.push(`Its mail is delivered to ${show(f.mail.mx[0].host)}${f.mail.provider ? `, which is ${show(f.mail.provider)}` : ""}.`);
    }
  }
  if (out.length === 0) out.push(`I found nothing about ${show(host)}. The list of what failed is below.`);
  return out;
}

/** Why a contact deserves the trust level it was given, when the result does not say. */
export function trustReason(c: ContactOut): string {
  if (c.confidence_note) return show(c.confidence_note, 600);
  if (c.role === "registrar_abuse") return "The registry publishes this as the registrar's abuse contact. Accredited registrars are required to have one and to act on reports.";
  return "The regional registry publishes this as the abuse contact for the address block.";
}

export function foundHow(c: ContactOut): string {
  const where = hostOf(c.source);
  return c.confidence === "low" && c.role !== "registrar_abuse"
    ? `Listed in the registry record at ${where}, but not as an abuse contact.`
    : `Published as the abuse contact in the registry record at ${where}.`;
}

export function delayWords(seconds: number | undefined): string | null {
  if (seconds === undefined) return null;
  const abs = Math.abs(seconds);
  const size = abs < 90 ? `${abs} s` : abs < 5400 ? `${Math.round(abs / 60)} min` : abs < 172_800 ? `${Math.round(abs / 3600)} h` : `${Math.round(abs / 86_400)} days`;
  if (seconds < 0) return `${size} before the hop below it, which cannot be right`;
  return `${size} after the hop below it`;
}

export const TRUST: Record<HeaderAnalysis["hops"][number]["trust"], { label: string; meaning: string }> = {
  receiver: { label: "Observed", meaning: "Written by the receiving side. What it records, it saw." },
  assumed: { label: "Assumed", meaning: "Probably written by the receiving side. I judged that from reverse DNS." },
  claimed: { label: "Claim", meaning: "Written before the hand-off. A sender can put anything here." },
};

export const CONFIDENCE: Record<"high" | "medium" | "low", string> = {
  high: "High confidence",
  medium: "Medium confidence",
  low: "Low confidence",
};
