import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, headerFixture, input, lookUp, open, results, submit, test } from "./fixtures.js";

const shots = fileURLToPath(new URL("../../screenshots/", import.meta.url));
mkdirSync(shots, { recursive: true });

async function audit(page: Page): Promise<void> {
  const found = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(found.violations.map((v) => `${v.id}: ${v.help} (${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(", ")})`)).toEqual([]);
}

/** The whole page, or its top when the page is taller than the browser can capture in one image. */
async function shot(page: Page, path: string): Promise<void> {
  const height = await page.evaluate(() => document.documentElement.scrollHeight * window.devicePixelRatio);
  await page.screenshot({ path, fullPage: height < 30_000 });
}

async function noSidewaysScroll(page: Page): Promise<void> {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
}

for (const scheme of ["light", "dark"] as const) {
  test.describe(`accessibility, ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test("the empty page", async ({ page }, info) => {
      await open(page);
      await audit(page);
      await noSidewaysScroll(page);
      await shot(page, `${shots}${info.project.name}-${scheme}-1-empty.png`);
    });

    test("a lookup result and its drafted report", async ({ page }, info) => {
      await open(page);
      await lookUp(page, "example.com");
      await audit(page);
      await noSidewaysScroll(page);
      await shot(page, `${shots}${info.project.name}-${scheme}-2-lookup.png`);

      await page.getByLabel("What kind of abuse is it?").selectOption("phishing");
      await page.getByLabel("What happened?").fill("This page imitates a bank login form.");
      await page.getByLabel("URLs involved").fill("https://example.com/login");
      await page.getByRole("button", { name: "Draft the report" }).click();
      await expect(page.locator("#draft-h")).toBeFocused();
      await audit(page);
      await noSidewaysScroll(page);
      await page.locator(".report").last().scrollIntoViewIfNeeded();
      await shot(page, `${shots}${info.project.name}-${scheme}-3-report.png`);
    });

    test("a header analysis of a forgery", async ({ page }, info) => {
      await open(page);
      await input(page).fill(headerFixture("helo-borrows-receiver-name.txt"));
      await submit(page);
      await expect(results(page).locator("h2")).toBeFocused();
      await audit(page);
      await noSidewaysScroll(page);
      await shot(page, `${shots}${info.project.name}-${scheme}-4-headers.png`);
    });

    test("an error and a blocked registry", async ({ page }) => {
      await open(page);
      await input(page).fill("127.0.0.1");
      await submit(page);
      await audit(page);
      await lookUp(page, "example.tz");
      await audit(page);
      await noSidewaysScroll(page);
    });
  });
}

test("touch targets are at least 24 by 24 CSS pixels", async ({ page }) => {
  await open(page);
  await lookUp(page, "8.8.8.8");
  const small = await page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>("button, a, input, select, textarea, summary")]
      // Links inside a sentence are exempt (WCAG 2.2, 2.5.8, inline exception).
      .filter((el) => el.offsetParent !== null && !el.classList.contains("skip") && !(el.tagName === "A" && el.closest("p") && !el.classList.contains("button")))
      .map((el) => ({ what: `${el.tagName} ${el.textContent?.slice(0, 20) ?? ""}`, box: el.getBoundingClientRect() }))
      .filter(({ box }) => box.width < 24 || box.height < 24)
      .map(({ what, box }) => `${what} ${Math.round(box.width)}x${Math.round(box.height)}`),
  );
  expect(small).toEqual([]);
});
