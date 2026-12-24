import { UserError } from "../../src/errors.js";
import type { IncidentType, ReportInput } from "../../src/report.js";
import type { HeaderAnalysis } from "../../src/schema.js";
import sampleHeaders from "../../test/fixtures/headers/forged-spf-below-handoff.txt";
import { append, byId, clear, data, el } from "./dom.js";
import { Engine, RESOLVER_CHOICES, type LookupResult, type Plan, type ResolverChoice } from "./engine.js";
import { headersView, lookupView, planView, reportView, requestsView } from "./views.js";

/** Longest paste the page will look at. The header parser's own limit is 256 KB. */
const MAX_INPUT = 400_000;

const engine = new Engine();
const input = byId<HTMLTextAreaElement>("input");
const form = byId<HTMLFormElement>("ask");
const go = byId<HTMLButtonElement>("go");
const planBox = byId("plan");
const status = byId("status");
const results = byId("results");

let busy = false;
let planTimer: number | undefined;
let planSerial = 0;

function resolver(): ResolverChoice {
  const checked = form.querySelector<HTMLInputElement>('input[name="resolver"]:checked')?.value;
  return RESOLVER_CHOICES.find((choice) => choice === checked) ?? "off";
}

function say(message: string, problem = false): void {
  status.textContent = message;
  status.classList.toggle("problem", problem);
}

function explain(err: unknown): string {
  if (err instanceof UserError) return err.message;
  // Anything else is a bug in this page. The detail goes to the console, not to the screen.
  console.error("blame:", err);
  return "Something went wrong inside this page. The detail is in the browser console.";
}

async function currentPlan(): Promise<Plan> {
  const text = input.value;
  if (text.length > MAX_INPUT) {
    return { kind: "invalid", message: `That is ${text.length.toLocaleString("en")} characters. Paste only the headers, or one address, domain or URL.` };
  }
  return engine.plan(text, resolver());
}

/** Redraws the disclosure. Runs on every change to the input, and makes no requests. */
async function showPlan(): Promise<void> {
  const serial = ++planSerial;
  let plan: Plan;
  try {
    plan = await currentPlan();
  } catch (err) {
    plan = { kind: "invalid", message: explain(err) };
  }
  if (serial !== planSerial) return;
  planBox.replaceChildren(planView(plan, resolver() === "off"));
  go.textContent = plan.kind === "headers" ? "Read the headers" : "Look up";
}

function schedulePlan(): void {
  window.clearTimeout(planTimer);
  planTimer = window.setTimeout(() => void showPlan(), 200);
}

function setBusy(on: boolean): void {
  busy = on;
  for (const button of document.querySelectorAll<HTMLButtonElement>("button[data-sends]")) button.setAttribute("aria-disabled", String(on));
  go.setAttribute("aria-disabled", String(on));
}

function focusHeading(root: HTMLElement): void {
  const heading = root.querySelector<HTMLElement>("h2, h4[tabindex]");
  heading?.focus({ preventScroll: false });
  heading?.scrollIntoView({ block: "start" });
}

async function copyText(text: string, button: HTMLButtonElement): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
    say("The report is on your clipboard. Nothing was sent.");
  } catch {
    // No clipboard permission. Select the text so one keystroke copies it.
    const pre = button.closest(".draft")?.querySelector("pre");
    if (pre) {
      const range = document.createRange();
      range.selectNodeContents(pre);
      const selection = window.getSelection();
      selection?.removeAllRanges();
      selection?.addRange(range);
    }
    say("The browser would not let me use the clipboard. The report text is selected: copy it with your keyboard.", true);
  }
  window.setTimeout(() => {
    button.textContent = "Copy the report";
  }, 2_500);
}

interface ReportContext {
  result: LookupResult;
  headersRaw?: string;
  analysis?: HeaderAnalysis;
}

const INCIDENTS: [IncidentType, string][] = [
  ["phishing", "Phishing page or message"],
  ["malware", "Malware distribution"],
  ["spam", "Spam (unsolicited bulk email)"],
  ["scanning", "Port scanning"],
  ["brute_force", "Repeated login attempts"],
  ["other", "Something else"],
];

function field(id: string, label: string, control: HTMLElement, hint?: string): HTMLElement {
  control.id = id;
  if (hint) control.setAttribute("aria-describedby", `${id}-hint`);
  return el("div", { class: "field" }, el("label", { for: id }, label), hint ? el("p", { class: "hint", id: `${id}-hint` }, hint) : null, control);
}

function reportForm(context: ReportContext): HTMLElement {
  const f = context.result.findings;
  const isIp = f.addresses[0]?.role === "queried";
  const fromHeaders = context.headersRaw !== undefined;

  const type = el(
    "select",
    { name: "incident_type", required: true },
    el("option", { value: "" }, "Choose one"),
    ...INCIDENTS.map(([value, label]) => el("option", { value, selected: (fromHeaders && value === "spam") || (f.query.input_kind === "url" && value === "phishing") }, label)),
  );
  const summary = el("textarea", { name: "summary", rows: "4", required: true, maxlength: "4000", spellcheck: "true" });
  const when = el("input", { type: "text", name: "observed_at", autocomplete: "off", spellcheck: "false", placeholder: "2026-12-01T14:05:00Z", maxlength: "64" });
  when.value = context.analysis?.hops[0]?.timestamp ?? "";
  const urls = el("textarea", { name: "urls", rows: "2", spellcheck: "false", maxlength: "20000" });
  if (f.query.input_kind === "url") urls.value = f.query.input;
  const sources = el("input", { type: "text", name: "source_ips", autocomplete: "off", spellcheck: "false", maxlength: "640" });
  if (isIp) sources.value = f.query.looked_up;
  const log = el("textarea", { name: "log_excerpt", rows: "3", spellcheck: "false", maxlength: "65536" });
  const include = el("input", { type: "checkbox", name: "include_headers", id: "report-headers", checked: fromHeaders });
  const name = el("input", { type: "text", name: "reporter_name", autocomplete: "name", maxlength: "200" });
  const email = el("input", { type: "email", name: "reporter_email", autocomplete: "email", maxlength: "320" });
  const roles = new Set(f.contacts.map((c) => c.role));
  const sendTo = el(
    "select",
    { name: "send_to" },
    el("option", { value: "auto" }, "Whoever can act fastest (the first contact above)"),
    roles.has("hosting_network_abuse") ? el("option", { value: "hosting" }, "The hosting network") : null,
    roles.has("registrar_abuse") ? el("option", { value: "registrar" }, "The registrar") : null,
    roles.has("mail_network_abuse") ? el("option", { value: "mail" }, "The mail network") : null,
  );
  const problem = el("p", { class: "problem", id: "report-problem", role: "alert" });
  const output = el("div", { id: "draft" });
  const submit = el("button", { type: "submit", "data-sends": "" }, "Draft the report");

  const reportFormEl = el(
    "form",
    { class: "report-form", novalidate: true, "aria-labelledby": "report-h" },
    field("report-type", "What kind of abuse is it?", type),
    field(
      "report-summary",
      "What happened?",
      summary,
      "In your own words, limited to what you saw. It goes into the report exactly as you write it, so leave out guesses about who is behind it.",
    ),
    field("report-when", "When did you see it?", when, "With a timezone. Operators reassign addresses, and match reports against logs kept in UTC."),
    field("report-urls", "URLs involved", urls, "One per line. They are defanged in the draft."),
    field("report-sources", "Source addresses", sources, "Separated by spaces or commas."),
    field("report-log", "Log lines", log, "Quoted exactly as you paste them."),
    fromHeaders
      ? el(
          "div",
          { class: "field check" },
          include,
          el("label", { for: "report-headers" }, "Include the full headers I pasted"),
          el(
            "p",
            { class: "hint" },
            "An abuse desk cannot find the account without them. They contain the recipient's address, which is probably yours.",
          ),
        )
      : null,
    roles.size > 1 ? field("report-to", "Address it to", sendTo) : null,
    field("report-name", "Your name (optional)", name, "For the signature. It stays in this page until you send the mail yourself."),
    field("report-email", "Your email (optional)", email),
    problem,
    el("p", { class: "actions" }, submit),
    el(
      "p",
      { class: "quiet" },
      "Drafting repeats the lookup above, which is answered from this visit's memory, and contacts no one new.",
    ),
  );
  reportFormEl.addEventListener("submit", (event) => {
    event.preventDefault();
    if (busy) return;
    const incident = INCIDENTS.find(([value]) => value === type.value)?.[0];
    problem.textContent = "";
    if (!incident) {
      problem.textContent = "Choose what kind of abuse this is.";
      type.focus();
      return;
    }
    if (summary.value.trim().length < 10) {
      problem.textContent = "Say what happened, in a sentence or two.";
      summary.focus();
      return;
    }
    const lines = (text: string, separator: RegExp): string[] => text.split(separator).map((s) => s.trim()).filter((s) => s !== "");
    const report: ReportInput = {
      target: f.query.input,
      incident_type: incident,
      summary: summary.value,
      evidence: {
        urls: lines(urls.value, /\r\n?|\n/).slice(0, 50),
        observed_at: lines(when.value, /[,;]|\r\n?|\n/).slice(0, 50),
        source_ips: lines(sources.value, /[\s,;]+/).slice(0, 50),
        ...(log.value.trim() ? { log_excerpt: log.value } : {}),
        ...(fromHeaders && include.checked && context.headersRaw ? { email_headers: context.headersRaw } : {}),
      },
      reporter: { ...(name.value.trim() ? { name: name.value } : {}), ...(email.value.trim() ? { email: email.value } : {}) },
      send_to: sendTo.value === "hosting" || sendTo.value === "registrar" || sendTo.value === "mail" ? sendTo.value : "auto",
    };
    setBusy(true);
    say("Drafting.");
    engine
      .draft(report, resolver())
      .then(({ report: drafted, requests }) => {
        output.replaceChildren(reportView(drafted, (text, button) => void copyText(text, button)));
        if (requests.length > 0) append(output, requestsView(requests, "draft"));
        say("The draft is ready. Nothing was sent.");
        focusHeading(output);
      })
      .catch((err: unknown) => {
        problem.textContent = explain(err);
        say("No draft.", true);
      })
      .finally(() => {
        setBusy(false);
      });
  });

  return el(
    "section",
    { class: "report", "aria-labelledby": "report-h" },
    el("h3", { id: "report-h" }, "Draft an abuse report"),
    el(
      "p",
      {},
      "The draft states what you saw, shows how the recipient was identified, and asks them to look. It accuses no one of more than the evidence shows. " +
        "You read it, and you send it from your own mail client.",
    ),
    reportFormEl,
    output,
  );
}

async function runLookup(plan: Plan, mount: HTMLElement, idPrefix: string, context: Omit<ReportContext, "result">): Promise<void> {
  if (plan.kind !== "lookup") return;
  setBusy(true);
  const expected = plan.hosts.map((h) => h.host).join(" and ");
  say(expected ? `Asking ${expected}.` : "Nothing to ask.");
  try {
    const result = await engine.lookup(plan, resolver());
    const view = lookupView(result, plan, __VERSION__, idPrefix);
    append(view, reportForm({ result, ...context }));
    mount.replaceChildren(view);
    say(`Done. ${result.requests.length} request${result.requests.length === 1 ? "" : "s"} made.`);
    focusHeading(view);
  } catch (err) {
    say(explain(err), true);
  } finally {
    setBusy(false);
  }
}

function readHeaders(raw: string): void {
  const before = engine.requests.length;
  let analysis: HeaderAnalysis;
  try {
    analysis = engine.headers(raw);
  } catch (err) {
    say(explain(err), true);
    return;
  }
  const followUp = el("div", { id: "follow-up" });
  let serial = 0;
  const view = headersView(
    analysis,
    engine.requests.length - before,
    {
      lookupButton(ip, label) {
        const id = `origin-plan-${serial++}`;
        const note = el("p", { class: "quiet", id }, "Working out who that would contact.");
        const button = el("button", { type: "button", "data-sends": "", "aria-describedby": id }, label);
        const describe = (p: Plan): void => {
          note.replaceChildren(
            ...(p.kind === "lookup"
              ? [
                  "This is a lookup, and it does leave the page. It contacts ",
                  ...p.hosts.flatMap((h, i) => [i > 0 ? " and " : "", data(h.host)]),
                  ", who will see that address. The headers stay here.",
                ]
              : ["That address cannot be looked up."]),
          );
        };
        // The disclosure is drawn before the button can do anything.
        void engine.plan(ip, resolver()).then(describe);
        button.addEventListener("click", () => {
          if (busy) return;
          void engine.plan(ip, resolver()).then((plan) => {
            describe(plan);
            return runLookup(plan, followUp, "origin", { headersRaw: raw, analysis });
          });
        });
        return el("div", { class: "next" }, el("p", { class: "actions" }, button), note);
      },
    },
    "headers",
  );
  results.replaceChildren(view, followUp);
  say("Headers read. No requests were made.");
  focusHeading(view);
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (busy) return;
  window.clearTimeout(planTimer);
  void (async () => {
    const plan = await currentPlan();
    planBox.replaceChildren(planView(plan, resolver() === "off"));
    switch (plan.kind) {
      case "empty":
        say("Paste something first.", true);
        input.focus();
        return;
      case "invalid":
        say(plan.message, true);
        input.focus();
        return;
      case "headers":
        readHeaders(input.value);
        return;
      case "lookup":
        await runLookup(plan, results, "lookup", {});
    }
  })();
});

input.addEventListener("input", () => {
  // A paste far beyond any real set of headers is dropped on arrival. Browsers
  // lay out megabytes of text in a box slowly enough to freeze the page.
  if (input.value.length > MAX_INPUT) {
    const length = input.value.length;
    input.value = "";
    clear(results);
    say(`That was ${length.toLocaleString("en")} characters, so I dropped it. Paste only the headers, or one address, domain or URL.`, true);
    void showPlan();
    return;
  }
  schedulePlan();
});
for (const radio of form.querySelectorAll<HTMLInputElement>('input[name="resolver"]')) radio.addEventListener("change", () => void showPlan());

byId("clear").addEventListener("click", () => {
  input.value = "";
  clear(results);
  say("Cleared.");
  void showPlan();
  input.focus();
});

for (const button of document.querySelectorAll<HTMLButtonElement>("button[data-example]")) {
  button.addEventListener("click", () => {
    const example = button.dataset["example"] ?? "";
    input.value = example === "headers" ? sampleHeaders : example;
    void showPlan();
    input.focus();
    say("Filled in. Nothing is sent until you press the button.");
  });
}

// Ctrl or Cmd with Enter submits from the text box, where Enter alone is a new line.
input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) form.requestSubmit();
});

byId("version").textContent = `v${__VERSION__}, built from ${__COMMIT__}`;
document.documentElement.dataset["ready"] = "true";
void showPlan();
