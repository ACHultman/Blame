import { test as base, expect, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { hostileRdap, recorded, type Recorded } from "../recorded.js";

export { expect };

const headersDir = fileURLToPath(new URL("../../../test/fixtures/headers/", import.meta.url));
export const headerFixture = (file: string): string => readFileSync(`${headersDir}${file}`, "utf8");

export interface HeaderCase {
  file: string;
  kind: string;
  story: string;
  origin: string | null;
  confidence?: "high" | "medium" | "low";
  innocent?: string;
  alternative?: string;
  warning?: string;
  authentication_written_by_receiver?: boolean;
}
export const headerCases = JSON.parse(headerFixture("cases.json")) as HeaderCase[];

/** How a recorded host should answer in one test. */
type Override = Recorded | "no-cors" | "refuse";

export interface Net {
  /** Every request the page made to anywhere but its own origin, in order. */
  external: string[];
  /** Dialogs the page opened. A page that only writes text opens none. */
  dialogs: string[];
  /** Console errors and uncaught exceptions. */
  errors: string[];
  override(url: string, how: Override): void;
  hostile(url: string, name: string): void;
  hosts(): string[];
}

export const test = base.extend<{ net: Net }>({
  // Automatic: a test that forgets to ask for it still cannot reach the real internet.
  net: [
    async ({ page, baseURL }, use) => {
    const origin = new URL(baseURL ?? "").origin;
    const overrides = new Map<string, Override>();
    const net: Net = {
      external: [],
      dialogs: [],
      errors: [],
      override: (url, how) => void overrides.set(url, how),
      hostile: (url, name) => void overrides.set(url, hostileRdap(name)),
      hosts: () => [...new Set(net.external.map((url) => new URL(url).host))].sort(),
    };
    page.on("dialog", (dialog) => {
      net.dialogs.push(dialog.message());
      void dialog.dismiss();
    });
    page.on("pageerror", (error) => net.errors.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") net.errors.push(message.text());
    });
    await page.route("**/*", async (route) => {
      const url = route.request().url();
      if (url.startsWith(origin)) return route.continue();
      net.external.push(url);
      const how = overrides.get(decodeURI(url)) ?? recorded(url);
      if (how === "refuse" || how === null) return route.abort("connectionrefused");
      if (how === "no-cors") {
        // A real answer that grants access to some other origin. Playwright adds a
        // permissive CORS header to a fulfilled response that has none, so
        // "no header" cannot be staged. A header naming someone else can, and
        // the browser withholds the answer from the page in the same way.
        const real = recorded(url);
        return route.fulfill({
          status: 200,
          contentType: "application/rdap+json",
          headers: { "access-control-allow-origin": "https://registry-portal.example" },
          body: real?.body ?? "{}",
        });
      }
      return route.fulfill({ status: how.status, contentType: how.contentType, headers: { "access-control-allow-origin": "*" }, body: how.body });
    });
    await use(net);
    },
    { auto: true },
  ],
});

export async function open(page: Page): Promise<void> {
  await page.goto("./");
  await expect(page.locator("html")).toHaveAttribute("data-ready", "true");
}

export const input = (page: Page) => page.getByLabel("Address, domain, URL, or email headers");
export const plan = (page: Page) => page.locator("#plan");
export const results = (page: Page) => page.locator("#results");
export const status = (page: Page) => page.locator("#status");

/** Types a target, waits for the disclosure to describe it, and returns the hosts it lists. */
export async function ask(page: Page, text: string): Promise<void> {
  await input(page).fill(text);
  await expect(plan(page).locator("strong")).toBeVisible();
}

export async function submit(page: Page): Promise<void> {
  await page.locator("#go").click();
}

export async function lookUp(page: Page, text: string): Promise<void> {
  await ask(page, text);
  await submit(page);
  await expect(results(page).locator("h2").first()).toBeFocused();
}

/** The result's JSON, as the page shows it. */
export async function shownJson(page: Page, scope = "#results"): Promise<Record<string, unknown>> {
  const text = await page.locator(`${scope} pre.json`).first().textContent();
  return JSON.parse(text ?? "null") as Record<string, unknown>;
}

/** Nothing the page drew from data became markup: no script, image, frame, link or handler inside the results. */
export async function expectInert(page: Page, net: Net): Promise<void> {
  const found = await page.evaluate(() => {
    const root = document.getElementById("results");
    const plan = document.getElementById("plan");
    const bad = [...(root?.querySelectorAll("script, img, svg, iframe, object, embed, style, link, base, meta, form[action]") ?? []), ...(plan?.querySelectorAll("script, img, svg, iframe, a") ?? [])];
    const links = [...(root?.querySelectorAll("a[href]") ?? [])].map((a) => a.getAttribute("href") ?? "").filter((href) => !href.startsWith("mailto:"));
    const handlers = [...(root?.querySelectorAll("*") ?? [])].filter((el) => el.getAttributeNames().some((name) => name.startsWith("on")));
    return { bad: bad.map((el) => el.tagName), links, handlers: handlers.length, title: document.title };
  });
  expect(found.bad).toEqual([]);
  expect(found.links).toEqual([]);
  expect(found.handlers).toBe(0);
  expect(found.title).toBe("Blame: who runs this address, and where to report it");
  expect(net.dialogs).toEqual([]);
}
