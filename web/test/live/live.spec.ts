import { expect, test, type Page } from "@playwright/test";
import { mkdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const shots = fileURLToPath(new URL("../../screenshots-live/", import.meta.url));
mkdirSync(shots, { recursive: true });
const forged = readFileSync(new URL("../../../test/fixtures/headers/forged-spf-below-handoff.txt", import.meta.url), "utf8");

/** Every request the page makes to another origin, as the browser reports it. Nothing is intercepted here. */
function watch(page: Page, baseURL: string): string[] {
  const origin = new URL(baseURL).origin;
  const seen: string[] = [];
  page.on("request", (request) => {
    if (!request.url().startsWith(origin)) seen.push(request.url());
  });
  return seen;
}

async function lookUp(page: Page, target: string): Promise<{ planned: string[] }> {
  await page.goto("./");
  await expect(page.locator("html")).toHaveAttribute("data-ready", "true");
  await page.getByLabel("Address, domain, URL, or email headers").fill(target);
  await expect(page.locator("#plan strong")).toBeVisible();
  const planned = await page.locator("#plan .hosts .data").allTextContents();
  await page.locator("#go").click();
  await expect(page.locator("#results h2").first()).toBeFocused({ timeout: 45_000 });
  return { planned };
}

test.beforeEach(async () => {
  // A pause between lookups. These are other people's servers.
  await new Promise((resolve) => setTimeout(resolve, 3_000));
});

const CASES = [
  { target: "1.1.1.1", contact: "helpdesk@apnic.net", hosts: ["cloudflare-dns.com", "rdap.apnic.net"] },
  { target: "8.8.8.8", contact: "network-abuse@google.com", hosts: ["cloudflare-dns.com", "rdap.arin.net"] },
];

for (const { target, contact, hosts } of CASES) {
  test(`${target}: the real registry answers the deployed page`, async ({ page, baseURL }, info) => {
    const seen = watch(page, baseURL ?? "");
    await lookUp(page, target);
    await expect(page.locator("#results")).toContainText(contact);
    await expect(page.locator("#results .requests li")).toHaveCount(seen.length);
    for (const line of await page.locator("#results .requests li").allTextContents()) expect(line).toMatch(/HTTP 200$/);
    expect([...new Set(seen.map((url) => new URL(url).host))].sort()).toEqual(hosts);
    await expect(page.locator("#results section[aria-labelledby='lookup-unchecked']")).toContainText("Every lookup I set out to make was answered.");
    await page.screenshot({ path: `${shots}${info.project.name}-${target}.png`, fullPage: true });
  });
}

test("example.com: registry, resolver and regional registry all answer, and only announced hosts are contacted", async ({ page, baseURL }, info) => {
  const seen = watch(page, baseURL ?? "");
  const { planned } = await lookUp(page, "example.com");
  await expect(page.locator("#results h2").first()).toHaveText("Who is responsible for example.com");
  await expect(page.locator("#results .contact").first()).toBeVisible();
  await expect(page.locator("#results")).toContainText("rdap.verisign.com");
  const contacted = [...new Set(seen.map((url) => new URL(url).host))];
  expect(contacted).toContain("rdap.verisign.com");
  expect(contacted).toContain("cloudflare-dns.com");
  for (const host of contacted) expect(planned, `${host} was contacted without being announced`).toContain(host);
  for (const line of await page.locator("#results .requests li").allTextContents()) expect(line).toMatch(/HTTP 200$/);
  await page.screenshot({ path: `${shots}${info.project.name}-example.com.png`, fullPage: true });
});

test("8.8.8.8 with Google as the resolver: dns.google answers cross-origin", async ({ page, baseURL }) => {
  const seen = watch(page, baseURL ?? "");
  await page.goto("./");
  await page.getByLabel("Google").check();
  await page.getByLabel("Address, domain, URL, or email headers").fill("8.8.8.8");
  await page.locator("#go").click();
  await expect(page.locator("#results h2").first()).toBeFocused({ timeout: 45_000 });
  await expect(page.locator("#results")).toContainText("AS15169");
  expect([...new Set(seen.map((url) => new URL(url).host))].sort()).toEqual(["dns.google", "rdap.arin.net"]);
});

test("headers are read on the deployed page without a single request", async ({ page, baseURL, context }, info) => {
  await page.goto("./");
  await expect(page.locator("html")).toHaveAttribute("data-ready", "true");
  const seen: string[] = [];
  page.on("request", (request) => seen.push(request.url()));
  await context.setOffline(true);
  await page.getByLabel("Address, domain, URL, or email headers").fill(forged);
  await page.locator("#go").click();
  await expect(page.locator("#results .lede .data")).toHaveText("8.8.8.8");
  await expect(page.locator("#results .lede")).not.toContainText("1.1.1.1");
  await expect(page.locator("#results .warnings")).toContainText("built to shift blame onto 1.1.1.1");
  await page.waitForTimeout(500);
  expect(seen).toEqual([]);
  expect(baseURL).toBeTruthy();
  await page.screenshot({ path: `${shots}${info.project.name}-forged-headers.png`, fullPage: true });
});

test("the deployed page carries its policy, and the policy holds", async ({ page }) => {
  await page.goto("./");
  const csp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute("content");
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("require-trusted-types-for 'script'");
  const blocked = await page.evaluate(async () => {
    try {
      await fetch("https://example.org/");
      return false;
    } catch {
      return true;
    }
  });
  expect(blocked).toBe(true);
  await expect(page.locator("#version")).toContainText(/v\d+\.\d+\.\d+, built from [0-9a-f]{12}/);
});
