import { expect, expectInert, headerFixture, input, lookUp, open, results, status, submit, test } from "./fixtures.js";

test.describe("drafting a report", () => {
  test("a draft for a phishing URL: addressed, factual, defanged, and sent by no one", async ({ page, net }) => {
    await open(page);
    await lookUp(page, "https://example.com/login");
    const before = net.external.length;

    await expect(page.getByLabel("What kind of abuse is it?")).toHaveValue("phishing");
    await expect(page.getByLabel("URLs involved")).toHaveValue("https://example.com/login");
    await page.getByLabel("What happened?").fill("This page imitates my bank's login form and asks for a card number.");
    await page.getByLabel("When did you see it?").fill("2026-12-01T10:00:00Z");
    await page.getByRole("button", { name: "Draft the report" }).click();

    await expect(page.locator("#draft-h")).toBeFocused();
    const body = (await page.locator("pre.report").textContent()) ?? "";
    expect(body).toContain("hxxps[://]example[.]com/login");
    expect(body).not.toContain("https://example.com/login");
    expect(body).toContain("This page imitates my bank's login form and asks for a card number.");
    expect(body).toContain("2026-12-01T10:00:00Z");
    expect(body).toMatch(/defanged/);
    // Facts and a request. No verdicts.
    expect(body).not.toMatch(/criminal|fraudster|scammer|guilty|illegal/i);
    await expect(page.locator(".draft dl")).toContainText("abuse@cloudflare.com");

    const href = (await page.getByRole("link", { name: "Open in your mail client" }).getAttribute("href")) ?? "";
    expect(href.startsWith("mailto:abuse%40cloudflare.com?subject=")).toBe(true);
    await expect(page.locator(".draft")).toContainText("You send it. This page cannot.");
    await expect(status(page)).toHaveText("The draft is ready. Nothing was sent.");

    // Drafting reused what the lookup had already fetched.
    expect(net.external.length).toBe(before);
    for (const url of net.external) expect(new URL(url).pathname).not.toMatch(/mail|send|report/);
    await expectInert(page, net);
    expect(net.errors).toEqual([]);
  });

  test("copies the whole report as plain text", async ({ page, context, browserName }) => {
    test.skip(browserName !== "chromium", "Clipboard permissions can only be granted to Chromium in Playwright.");
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await open(page);
    await lookUp(page, "8.8.8.8");
    await page.getByLabel("What kind of abuse is it?").selectOption("brute_force");
    await page.getByLabel("What happened?").fill("Repeated SSH login attempts against my server.");
    await page.getByLabel("Log lines").fill("Dec  1 10:00:00 host sshd[1]: Failed password for root from 8.8.8.8");
    await page.getByRole("button", { name: "Draft the report" }).click();
    await page.getByRole("button", { name: "Copy the report" }).click();
    await expect(status(page)).toHaveText("The report is on your clipboard. Nothing was sent.");
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    expect(copied).toMatch(/^To: network-abuse@google\.com\nSubject: .+\n\n/);
    expect(copied).toContain("8[.]8[.]8[.]8");
    expect(copied).toContain("Failed password for root from 8.8.8.8");
  });

  test("refuses to draft without evidence, and says what is missing", async ({ page }) => {
    await open(page);
    await lookUp(page, "example.com");
    await page.getByRole("button", { name: "Draft the report" }).click();
    await expect(page.locator("#report-problem")).toHaveText("Choose what kind of abuse this is.");
    await page.getByLabel("What kind of abuse is it?").selectOption("malware");
    await page.getByRole("button", { name: "Draft the report" }).click();
    await expect(page.locator("#report-problem")).toHaveText("Say what happened, in a sentence or two.");
    await page.getByLabel("What happened?").fill("The site serves a trojan installer.");
    await page.getByRole("button", { name: "Draft the report" }).click();
    await expect(page.locator("#report-problem")).toContainText("I will not draft a report with no evidence");
    await expect(page.locator("#draft")).toBeEmpty();
  });

  test("forged headers: the report goes to the network that was observed, with the doubt stated", async ({ page, net }) => {
    await open(page);
    await input(page).fill(headerFixture("forged-spf-below-handoff.txt"));
    await submit(page);
    await results(page).getByRole("button", { name: "Look up 8.8.8.8" }).click();
    await expect(page.locator("#origin-h")).toBeFocused();
    await expect(page.getByLabel("What kind of abuse is it?")).toHaveValue("spam");
    await expect(page.getByLabel("Include the full headers I pasted")).toBeChecked();
    await page.getByLabel("What happened?").fill("Unsolicited bulk mail advertising a product I never asked about.");
    await page.getByRole("button", { name: "Draft the report" }).click();
    await expect(page.locator("#draft-h")).toBeFocused();

    await expect(page.locator(".draft dl")).toContainText("network-abuse@google.com");
    await expect(page.locator(".draft dl")).not.toContainText("apnic");
    const body = (await page.locator("pre.report").textContent()) ?? "";
    expect(body).toContain("8[.]8[.]8[.]8");
    expect(body).toMatch(/confidence: medium/);
    await expect(page.locator(".draft")).toContainText("medium confidence. Read the header analysis");
    // The innocent network was never asked about, let alone reported.
    expect(net.external.some((url) => url.includes("apnic") || url.includes("1.1.1.1"))).toBe(false);
    // The headers left the page only inside the draft the visitor is about to read.
    for (const url of net.external) expect(decodeURIComponent(url)).not.toContain("Received");
  });
});
