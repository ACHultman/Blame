import type { ContactOut, Findings, HeaderAnalysis, Report } from "../../src/schema.js";
import { visible } from "../../src/text.js";
import { append, data, el, list, type Child } from "./dom.js";
import type { LookupResult, Plan, RequestRecord } from "./engine.js";
import { mailtoLink } from "./mailto.js";
import { CONFIDENCE, ROLE, TRUST, delayWords, foundHow, hostOf, show, summarize, trustReason } from "./words.js";

/**
 * Drawing. Each function takes a result and returns elements built with el(),
 * so every value from a header or a registry record lands in a text node.
 */

const MAX_LISTED = 12;

function capped<T>(items: readonly T[], max = MAX_LISTED): { shown: T[]; more: number } {
  return { shown: items.slice(0, max), more: Math.max(0, items.length - max) };
}

function badge(level: "high" | "medium" | "low"): HTMLElement {
  return el("span", { class: `badge badge-${level}` }, CONFIDENCE[level]);
}

function section(title: string, id: string, ...children: Child[]): HTMLElement {
  return el("section", { "aria-labelledby": id }, el("h3", { id }, title), ...children);
}

function term(name: string, ...value: (Child | Child[])[]): Child[] {
  return [el("dt", {}, name), el("dd", {}, ...value.flat())];
}

/** The disclosure shown before anything is sent. */
export function planView(plan: Plan, resolverOff: boolean): HTMLElement {
  const box = el("div", { class: "plan" });
  switch (plan.kind) {
    case "empty":
      append(box, el("p", {}, "Nothing yet. This box will list every host the page is about to contact, before it contacts any."));
      break;
    case "invalid":
      append(box, el("p", {}, show(plan.message, 800)), el("p", { class: "quiet" }, "Nothing will be sent."));
      break;
    case "headers":
      append(
        box,
        el("p", {}, el("strong", {}, "Reading this as email headers.")),
        el(
          "p",
          {},
          `Nothing will be sent. All ${plan.bytes.toLocaleString("en")} bytes are parsed in this page and stay in this page. Headers ` +
            `carry names and addresses of real people, and they are not mine to pass on.`,
        ),
      );
      break;
    case "lookup": {
      append(box, el("p", {}, el("strong", {}, `Reading this as ${show(plan.reading)}.`)));
      if (plan.hosts.length === 0) {
        append(box, el("p", {}, "Nothing will be sent. There is no one this page is able to ask."));
      } else {
        append(
          box,
          el("p", {}, "Pressing the button contacts:"),
          el("ul", { class: "hosts" }, ...plan.hosts.map((h) => el("li", {}, data(h.host), ` ${show(h.why, 400)}`))),
        );
        if (plan.conditional) {
          append(
            box,
            el("p", {}, "And then, depending on the answers, one or more of:"),
            el("ul", { class: "hosts" }, el("li", {}, ...plan.conditional.hosts.flatMap((h, i) => [i > 0 ? ", " : "", data(h)]), ` ${plan.conditional.why}`)),
          );
        }
        append(
          box,
          el(
            "p",
            { class: "quiet" },
            "Each of them sees your IP address and what you asked about. No one else is contacted, and nothing is sent to the address or site you are asking about.",
          ),
        );
      }
      if (plan.skipped.length > 0) {
        append(box, el("p", {}, "Not asked:"), list(plan.skipped.map((s) => show(s, 600))));
      }
      if (resolverOff && plan.hosts.length > 0) append(box, el("p", { class: "quiet" }, "DNS is off."));
      break;
    }
  }
  return box;
}

export function requestsView(requests: readonly RequestRecord[], idPrefix: string): HTMLElement {
  if (requests.length === 0) {
    return section("Requests this page made", `${idPrefix}-requests`, el("p", {}, "None."));
  }
  const { shown, more } = capped(requests, 40);
  return section(
    "Requests this page made",
    `${idPrefix}-requests`,
    el("p", { class: "quiet" }, "All of them, in order. Answers already held from earlier in this visit are reused and do not appear."),
    el("ol", { class: "requests" }, ...shown.map((r) => el("li", {}, data(`GET ${r.url}`), ` ${r.outcome}`))),
    more > 0 ? el("p", { class: "quiet" }, `and ${more} more.`) : null,
  );
}

function contactCard(c: ContactOut): HTMLElement {
  const reach: Child[] = [];
  for (const email of c.emails) reach.push(el("li", {}, data(show(email, 320))));
  for (const url of c.urls) reach.push(el("li", {}, "Web form: ", data(show(url, 500))));
  for (const phone of c.phones) reach.push(el("li", {}, "Phone: ", data(show(phone, 40))));
  return el(
    "li",
    { class: "contact" },
    el("h4", {}, `${ROLE[c.role]}: ${c.organization ? show(c.organization) : "not named"}`),
    reach.length > 0 ? el("ul", { class: "reach" }, ...reach) : el("p", {}, "No contact published."),
    el(
      "dl",
      {},
      ...term("Report here for", show(c.report_here_for, 600)),
      ...term("How I found it", foundHow(c), " ", el("span", { class: "quiet" }, "Source: "), data(show(c.source, 400))),
      ...term("How far to trust it", badge(c.confidence), " ", trustReason(c)),
    ),
  );
}

function detailsOf(f: Findings): Child[] {
  const out: Child[] = [];
  if (f.domain) {
    const d = f.domain;
    const servers = capped(d.nameservers, 6);
    const status = capped(d.status, 8);
    out.push(
      el("h4", {}, `Domain ${show(d.name)}`),
      el(
        "dl",
        {},
        ...term("Registrar", d.registrar ? `${show(d.registrar)}${d.registrar_iana_id ? ` (IANA ID ${show(d.registrar_iana_id, 12)})` : ""}` : "not stated"),
        ...(d.registered ? term("Registered", show(d.registered.slice(0, 10), 12)) : []),
        ...(d.expires ? term("Expires", show(d.expires.slice(0, 10), 12)) : []),
        ...term(
          "Registrant",
          d.registrant === null
            ? "not returned"
            : d.registrant.individual
              ? "a private individual. The name is not repeated here."
              : d.registrant.redacted
                ? `withheld${d.registrant.organization ? `, listed as "${show(d.registrant.organization)}"` : ""}`
                : show(d.registrant.organization ?? d.registrant.name ?? "not stated"),
        ),
        ...(servers.shown.length > 0 ? term("Nameservers", ...servers.shown.flatMap((ns, i) => [i > 0 ? ", " : "", data(show(ns, 255))]), servers.more > 0 ? ` and ${servers.more} more` : "") : []),
        ...(status.shown.length > 0 ? term("Status", status.shown.map((s) => show(s, 60)).join(", ") + (status.more > 0 ? ` and ${status.more} more` : "")) : []),
        ...term("Source", ...capped(d.sources, 3).shown.flatMap((s, i) => [i > 0 ? ", " : "", data(show(s, 400))])),
      ),
    );
  }
  for (const a of capped(f.addresses, 6).shown) {
    const n = a.network;
    out.push(
      el("h4", {}, `Address ${a.address}`, a.role === "queried" ? "" : ` (${a.role === "web" ? "serves" : "receives mail for"} ${show(a.hostname ?? "")})`),
      el(
        "dl",
        {},
        ...(n
          ? [
              ...term("Block", data(show(n.cidrs[0] ?? n.range ?? "not stated", 100)), n.name ? ` named ${show(n.name)}` : ""),
              ...term("Registered to", n.organization ? show(n.organization) : "not stated", n.country ? ` (${show(n.country, 8)})` : ""),
              ...capped(n.registry_remarks, 3).shown.flatMap((r) => term("Registry remark", show(r, 400))),
              ...term("Source", data(show(n.source, 400))),
            ]
          : term("Block", "The registry lookup failed. See below.")),
        ...(a.asn
          ? term(
              "Announced by",
              `AS${a.asn.number}${a.asn.name ? ` ${show(a.asn.name)}` : ""}`,
              a.asn.announced_prefix ? ` as ${show(a.asn.announced_prefix, 60)}` : "",
              el("span", { class: "quiet" }, ` (${show(hostOf(a.asn.source), 80)})`),
            )
          : []),
      ),
    );
  }
  if (f.mail && !f.mail.null_mx && f.mail.mx.length > 0) {
    out.push(
      el("h4", {}, "Mail"),
      el("p", {}, f.mail.provider ? `${show(f.mail.provider)}. ` : "", "MX: ", ...f.mail.mx.flatMap((m, i) => [i > 0 ? ", " : "", data(show(m.host, 255)), ` (${m.priority})`])),
    );
  }
  return out;
}

/** A command line that asks the MCP server the same question, from the visitor's own machine. */
export function npxCommand(target: string, version: string): string | null {
  // The target goes into a shell command someone will paste. Hostnames and addresses only.
  if (!/^[a-z0-9.:-]{1,255}$/i.test(target)) return null;
  return (
    `npx -y @modelcontextprotocol/inspector --cli npx -y github:ACHultman/Blame#v${version} ` +
    `--method tools/call --tool-name who_to_blame --tool-arg target=${target}`
  );
}

export function lookupView(result: LookupResult, plan: Plan, version: string, idPrefix: string): HTMLElement {
  const f = result.findings;
  const subject = f.query.looked_up;
  const root = el("article", { class: "result" }, el("h2", { id: `${idPrefix}-h`, tabindex: "-1" }, `Who is responsible for ${show(subject)}`));

  append(root, ...summarize(f).map((sentence) => el("p", { class: "lede" }, sentence)));
  if (f.query.notes.length > 0) append(root, list(f.query.notes.map((n) => show(n, 600)), false, "notes"));

  append(
    root,
    section(
      "Where to report",
      `${idPrefix}-contacts`,
      f.contacts.length > 0
        ? el("ol", { class: "contacts" }, ...f.contacts.map(contactCard))
        : el("p", {}, "I found no abuse contact. What failed is listed below."),
      el(
        "p",
        { class: "quiet" },
        "These are role mailboxes published by registries. This tool finds operators and their abuse desks. It does not find " +
          "people: where a record names an individual, I leave their details out.",
      ),
    ),
  );

  const details = detailsOf(f);
  if (details.length > 0) append(root, section("The record", `${idPrefix}-record`, ...details));
  if (f.caveats.length > 0) append(root, section("Limits of this answer", `${idPrefix}-caveats`, list(f.caveats.map((c) => show(c, 800)))));

  const skipped = plan.kind === "lookup" ? plan.skipped : [];
  const failed = f.failed_lookups.map((fl) => `${show(fl.step, 200)}: ${show(fl.reason, 800)}`);
  const command = result.browserLimited ? npxCommand(subject, version) : null;
  append(
    root,
    section(
      "What I could not check",
      `${idPrefix}-unchecked`,
      failed.length + skipped.length === 0
        ? el("p", {}, "Every lookup I set out to make was answered.")
        : list([...failed, ...skipped.map((s) => show(s, 600))]),
      command
        ? el(
            "div",
            {},
            el(
              "p",
              {},
              "A web page can only ask servers that allow it, and only the ones in its own allow-list. The MCP server has neither limit, uses your " +
                "system's resolver, and follows the registry's link to the registrar. This asks it the same question from your machine (Node 22 or later). " +
                "On npm 12, add --allow-git=root after the second -y:",
            ),
            el("pre", { class: "command", tabindex: "0", "aria-label": "Command line" }, command),
          )
        : null,
    ),
    requestsView(result.requests, idPrefix),
    el(
      "details",
      {},
      el("summary", {}, "The result as JSON"),
      el("pre", { class: "json", tabindex: "0", "aria-label": "Result as JSON" }, visible(JSON.stringify(f, null, 2), { maxLength: 100_000, multiline: true })),
    ),
    el("p", { class: "quiet" }, `Retrieved ${show(f.retrieved_at, 40)}. Registration data only.`),
  );
  return root;
}

export interface HeaderActions {
  /** What looking an address up would contact, as one sentence. Resolved before the button is offered. */
  lookupButton(ip: string, label: string): HTMLElement;
}

export function headersView(a: HeaderAnalysis, requestsDuring: number, actions: HeaderActions, idPrefix: string): HTMLElement {
  const root = el("article", { class: "result" }, el("h2", { id: `${idPrefix}-h`, tabindex: "-1" }, "Where this message came from"));

  if (a.origin) {
    append(
      root,
      el("p", { class: "lede" }, "Most likely handed to your mail system by ", data(a.origin.ip), ". ", badge(a.origin.confidence)),
      el("p", {}, show(a.origin.explanation, 1_200)),
      section("How I got there", `${idPrefix}-reasoning`, list(a.origin.reasoning.map((r) => show(r, 1_000)), true)),
    );
    if (a.origin.alternatives.length > 0) {
      append(
        root,
        section(
          "Or it could be",
          `${idPrefix}-alternatives`,
          list(a.origin.alternatives.map((o) => [data(o.ip), `, ${show(o.condition, 800)}.`])),
        ),
      );
    }
    append(root, actions.lookupButton(a.origin.ip, `Look up ${a.origin.ip}`));
  } else {
    append(
      root,
      el("p", { class: "lede" }, "I cannot tell. No line in these headers records a public address handing the message to your mail system."),
      el("p", {}, show(a.next_step, 400)),
    );
  }

  if (a.warnings.length > 0) {
    append(root, section("Worth a second look", `${idPrefix}-warnings`, list(a.warnings.map((w) => show(w, 1_000)), false, "warnings")));
  }

  // The chain, newest first: the order it has in the message, and the order of trust.
  const hops: Child[] = [];
  let divided = false;
  for (const hop of a.hops) {
    if (hop.trust === "claimed" && !divided && hop.index > 0) {
      hops.push(
        el(
          "li",
          { class: "handoff" },
          "The hand-off. Everything below this line was written before the message reached your mail system. A sender can invent it.",
        ),
      );
      divided = true;
    }
    const trust = TRUST[hop.trust];
    const delay = delayWords(hop.delay_seconds);
    hops.push(
      el(
        "li",
        { class: `hop hop-${hop.trust}` },
        el("p", { class: "hop-line" }, el("span", { class: `tag tag-${hop.trust}` }, trust.label), ` Received line ${hop.index}`),
        el(
          "dl",
          {},
          ...term(
            "From",
            hop.from_ip ? data(hop.from_ip) : "no address recorded",
            hop.ip_scope === "private" ? " (a private address)" : "",
            hop.from_host ? [" calling itself ", data(show(hop.from_host, 255))] : "",
            hop.from_rdns ? [", reverse DNS ", data(show(hop.from_rdns, 255))] : "",
          ),
          ...term("By", hop.by_host ? data(show(hop.by_host, 255)) : "not stated", hop.protocol ? ` with ${show(hop.protocol, 24)}` : ""),
          ...(hop.timestamp ? term("When", el("time", { datetime: hop.timestamp }, hop.timestamp.replace("T", " ").replace(".000Z", " UTC")), delay ? `, ${delay}` : "") : []),
          ...term("Standing", trust.meaning),
        ),
      ),
    );
  }
  append(
    root,
    section(
      "Hop by hop",
      `${idPrefix}-hops`,
      el("p", { class: "quiet" }, "Newest first, as in the message. Mail servers add their line at the top, so trust runs out as you read down."),
      a.hops.length > 0 ? el("ol", { class: "hops", start: "0" }, ...hops) : el("p", {}, "There are no Received lines."),
    ),
  );

  const auth = a.authentication;
  const verdicts = (["spf", "dkim", "dmarc"] as const).filter((k) => auth[k] !== undefined);
  append(
    root,
    section(
      "SPF, DKIM and DMARC",
      `${idPrefix}-auth`,
      verdicts.length === 0
        ? el("p", {}, "No Authentication-Results header. I do not run these checks myself: that would mean DNS queries about the sender, and the answer the receiver got at delivery time is the one that counts.")
        : el(
            "div",
            {},
            el(
              "p",
              {},
              auth.written_by_receiver
                ? `As stated by ${auth.stated_by ? show(auth.stated_by, 255) : "the receiving side"}, in ${show(auth.header ?? "its results header", 40)}.`
                : `As stated in ${show(auth.header ?? "a results header", 40)}${auth.stated_by ? ` that names ${show(auth.stated_by, 255)}` : ""}. I cannot show that the receiver wrote it.`,
            ),
            el(
              "dl",
              { class: "verdicts" },
              ...(auth.spf ? term("SPF", data(show(auth.spf, 20)), auth.spf_checked ? [" for envelope sender ", data(show(auth.spf_checked, 320))] : "") : []),
              ...(auth.dkim ? term("DKIM", data(show(auth.dkim, 20)), auth.dkim_signed_by ? [" for ", data(show(auth.dkim_signed_by, 320))] : "") : []),
              ...(auth.dmarc ? term("DMARC", data(show(auth.dmarc, 20)), auth.dmarc_from ? [" for From domain ", data(show(auth.dmarc_from, 320))] : "") : []),
            ),
            auth.note ? el("p", { class: auth.written_by_receiver ? "quiet" : "caution" }, show(auth.note, 600)) : null,
          ),
    ),
  );

  const claimed = Object.entries(a.claimed).filter(([, v]) => (Array.isArray(v) ? v.length > 0 : Boolean(v)));
  if (claimed.length > 0) {
    append(
      root,
      section(
        "What the message says about itself",
        `${idPrefix}-claimed`,
        el("p", { class: "quiet" }, "Typed by the sender. None of it identifies anyone."),
        el("dl", {}, ...claimed.flatMap(([key, value]) => term(key.replace(/_/g, " "), data(show(Array.isArray(value) ? value.join(", ") : value, 600))))),
      ),
    );
  }
  append(
    root,
    section("Limits of this answer", `${idPrefix}-caveats`, list(a.caveats.map((c) => show(c, 800)))),
    section(
      "Requests this page made",
      `${idPrefix}-requests`,
      el(
        "p",
        { "data-requests": String(requestsDuring) },
        requestsDuring === 0 ? "None. The headers were parsed here and went nowhere." : `${requestsDuring}. That should be zero, and is a bug.`,
      ),
    ),
    el(
      "details",
      {},
      el("summary", {}, "The analysis as JSON"),
      el("pre", { class: "json", tabindex: "0", "aria-label": "Analysis as JSON" }, visible(JSON.stringify(a, null, 2), { maxLength: 100_000, multiline: true })),
    ),
  );
  return root;
}

export function reportView(report: Report, onCopy: (text: string, button: HTMLButtonElement) => void): HTMLElement {
  const link = mailtoLink(report.to, report.subject, report.body);
  const copy = el("button", { type: "button", class: "secondary" }, "Copy the report");
  copy.addEventListener("click", () => {
    onCopy(`To: ${report.to.join(", ")}\nSubject: ${report.subject}\n\n${report.body}`, copy);
  });
  return el(
    "div",
    { class: "draft" },
    el("h4", { id: "draft-h", tabindex: "-1" }, "The draft"),
    el(
      "dl",
      {},
      ...term("To", report.to.length > 0 ? data(report.to.map((t) => show(t, 320)).join(", ")) : "No abuse mailbox was found. See the notes below."),
      ...(report.recipient ? term("Who that is", `${show(report.recipient.organization ?? "not named")}. `, badge(report.recipient.confidence)) : []),
      ...term("Subject", data(show(report.subject, 400))),
    ),
    el("pre", { class: "report", tabindex: "0", "aria-label": "Report text" }, visible(report.body, { maxLength: 400_000, multiline: true })),
    el(
      "p",
      { class: "actions" },
      copy,
      link.href ? el("a", { class: "button", href: link.href }, "Open in your mail client") : null,
    ),
    el(
      "p",
      { class: "quiet" },
      link.href
        ? link.bodyOmitted
          ? "The link opens your own mail client with the recipient and subject filled in. The text is too long for a link, so copy it and paste it in. You send it. This page cannot."
          : "The link opens your own mail client with this draft in it. You send it. This page cannot."
        : "There is no address to put in a link. Copy the text and use the web form or contact listed above.",
      link.refused.length > 0 ? " One address in the record was not a plain email address, and I left it out of the link." : "",
    ),
    report.warnings.length > 0 ? el("div", {}, el("h4", {}, "Before you send it"), list(report.warnings.map((w) => show(w, 800)))) : null,
    report.other_recipients.length > 0
      ? el(
          "div",
          {},
          el("h4", {}, "Also worth a separate report"),
          list(report.other_recipients.map((o) => [`${show(o.organization ?? "not named")}: `, data(o.emails.map((e) => show(e, 320)).join(", ")), `. ${show(o.when_to_use, 600)}`])),
        )
      : null,
  );
}
