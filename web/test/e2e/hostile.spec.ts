import { ask, expect, expectInert, headerFixture, input, lookUp, open, plan, results, shownJson, status, submit, test } from "./fixtures.js";

const ARIN = "https://rdap.arin.net/registry/ip/8.8.8.8";

test.describe("hostile registry answers", () => {
  test("markup in a registry record is shown as the text it is", async ({ page, net }) => {
    net.hostile(ARIN, "rdap-script-injection");
    await open(page);
    await lookUp(page, "8.8.8.8");
    await expect(results(page)).toContainText('<img src=x onerror="document.title=\'pwned\'">');
    await expect(results(page)).toContainText("<script>");
    await expectInert(page, net);
    // The record's link to another server was not followed.
    expect(net.hosts()).toEqual(["cloudflare-dns.com", "rdap.arin.net"]);
    expect(net.errors).toEqual([]);
  });

  test("an address that smuggles mailto parameters never reaches a link", async ({ page, net }) => {
    net.hostile(ARIN, "rdap-script-injection");
    await open(page);
    await lookUp(page, "8.8.8.8");
    await expect(results(page).locator(".reach")).toContainText("abuse@example.net");
    await expect(results(page)).not.toContainText("victim@example.org");

    await page.getByLabel("What kind of abuse is it?").selectOption("scanning");
    await page.getByLabel("What happened?").fill("Port scans against my server from this address.");
    await page.getByLabel("When did you see it?").fill("2026-12-01T10:00:00Z");
    await page.getByRole("button", { name: "Draft the report" }).click();
    const link = page.getByRole("link", { name: "Open in your mail client" });
    await expect(link).toBeVisible();
    const href = (await link.getAttribute("href")) ?? "";
    expect(href.startsWith("mailto:abuse%40example.net?subject=")).toBe(true);
    expect(href).not.toMatch(/bcc|cc=|victim/i);
    expect(href.split("?")).toHaveLength(2);
    await expectInert(page, net);
  });

  test("a private person in a registry record is not named and their details are not shown", async ({ page, net }) => {
    net.hostile(ARIN, "rdap-individual");
    await open(page);
    await lookUp(page, "8.8.8.8");
    const text = (await results(page).textContent()) ?? "";
    for (const personal of ["Jordan", "jordan.personal@example.org", "555-0142", "Example Lane"]) expect(text).not.toContain(personal);
    await expect(results(page)).toContainText("I do not pass on personal contact details");
    await expect(results(page)).toContainText("It does not find people");
    await expectInert(page, net);
  });

  test("a lookalike name with a bidi override is shown in the order it was written, and flagged", async ({ page, net }) => {
    net.hostile(ARIN, "rdap-bidi-homoglyph");
    await open(page);
    await lookUp(page, "8.8.8.8");
    await expect(results(page)).toContainText("[U+202E]moc.elgoog[U+202C]");
    await expect(results(page)).toContainText("mixes Latin letters with Cyrillic ones");
    const raw = await page.evaluate(() => document.getElementById("results")?.textContent ?? "");
    expect(raw).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b]/);
    await expectInert(page, net);
  });

  test("an answer far larger than a registry record is dropped, not rendered", async ({ page, net }) => {
    net.override(ARIN, { status: 200, contentType: "application/rdap+json", body: JSON.stringify({ objectClassName: "ip network", name: "A".repeat(3_000_000) }) });
    await open(page);
    await lookUp(page, "8.8.8.8");
    await expect(results(page)).toContainText("I could not get the registry record for 8.8.8.8");
    await expect(results(page).locator("section[aria-labelledby='lookup-unchecked']")).toContainText("bytes. Giving up on it.");
    expect(((await results(page).textContent()) ?? "").length).toBeLessThan(20_000);
  });

  test("an answer that is not JSON, or not RDAP, is reported and nothing else happens", async ({ page, net }) => {
    net.override(ARIN, { status: 200, contentType: "text/html", body: "<html><script>document.title='pwned'</script><body onload=\"alert(1)\">Access denied</body></html>" });
    await open(page);
    await lookUp(page, "8.8.8.8");
    await expect(results(page)).toContainText("I could not get the registry record for 8.8.8.8");
    await expectInert(page, net);
  });

  test("a DNS answer carrying markup and private addresses is treated as data", async ({ page, net }) => {
    net.override("https://cloudflare-dns.com/dns-query?name=example.com&type=A", {
      status: 200,
      contentType: "application/dns-json",
      body: JSON.stringify({ Status: 0, Answer: [{ name: "example.com", type: 1, data: "<img src=x onerror=alert(1)>" }, { name: "example.com", type: 1, data: "127.0.0.1" }, { name: "example.com", type: 1, data: "104.20.23.154" }] }),
    });
    await open(page);
    await lookUp(page, "example.com");
    await expect(results(page)).toContainText("abuse@cloudflare.com");
    await expect(results(page)).toContainText("127.0.0.1");
    await expectInert(page, net);
    expect(net.external.some((url) => url.includes("127.0.0.1/") || url.includes("onerror"))).toBe(false);
  });
});

test.describe("hostile input", () => {
  test("headers full of markup are shown as text", async ({ page, net }) => {
    await open(page);
    await input(page).fill(headerFixture("script-injection.txt"));
    await submit(page);
    await expect(results(page).locator("h2")).toBeFocused();
    await expect(results(page)).toContainText("<script>");
    await expectInert(page, net);
  });

  test("hidden characters in headers are made visible, in the page and in its JSON", async ({ page, net }) => {
    await open(page);
    await input(page).fill(headerFixture("homoglyph-and-bidi.txt"));
    await submit(page);
    await expect(results(page).locator(".warnings")).toContainText("[U+");
    const text = await page.evaluate(() => document.getElementById("results")?.textContent ?? "");
    expect(text).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b]/);
    expect(JSON.stringify(await shownJson(page))).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b]/);
    await expectInert(page, net);
  });

  test("an enormous paste is dropped on arrival and sent nowhere", async ({ page, net }) => {
    await open(page);
    // Built inside the page: five megabytes, as a paste would deliver them.
    await input(page).evaluate((element) => {
      (element as HTMLTextAreaElement).value = `Received: from a by b; Mon, 1 Dec 2026 10:00:00 +0000\nX-Padding: ${"A".repeat(5_000_000)}\n`;
      element.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await expect(status(page)).toContainText("5,000,066 characters, so I dropped it. Paste only the headers");
    await expect(input(page)).toHaveValue("");
    await submit(page);
    await expect(status(page)).toHaveText("Paste something first.");
    await expect(results(page)).toBeEmpty();
    expect(net.external).toEqual([]);
  });

  test("headers just over the parser's limit are refused with the limit named", async ({ page, net }) => {
    await open(page);
    const big = `Received: from a by b; Mon, 1 Dec 2026 10:00:00 +0000\nX-Padding: ${"A".repeat(300_000)}\n`;
    await input(page).evaluate((element, value) => {
      (element as HTMLTextAreaElement).value = value;
      element.dispatchEvent(new Event("input", { bubbles: true }));
    }, big);
    await submit(page);
    await expect(status(page)).toContainText("256");
    await expect(results(page)).toBeEmpty();
    expect(net.external).toEqual([]);
  });

  test("1,800 Received lines do not hang the page, and only the first 50 are drawn", async ({ page, net }) => {
    await open(page);
    const line = "Received: from mail.example.net (mail.example.net [8.8.8.8]) by mx.example.org with ESMTP; Mon, 1 Dec 2026 10:00:00 +0000\n";
    const started = Date.now();
    await input(page).evaluate((element, value) => {
      (element as HTMLTextAreaElement).value = value;
      element.dispatchEvent(new Event("input", { bubbles: true }));
    }, line.repeat(1_800));
    await submit(page);
    await expect(results(page).locator("h2")).toBeFocused();
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(await results(page).locator(".hops .hop").count()).toBeLessThanOrEqual(50);
    await expect(results(page)).toContainText("50");
    expect(net.external).toEqual([]);
  });

  test("a lookalike domain is read as what it is, and the plan says so before anything is sent", async ({ page, net }) => {
    await open(page);
    await ask(page, "https://аpple.com/login");
    await expect(plan(page)).toContainText("xn--pple-43d.com");
    expect(net.external).toEqual([]);
    await submit(page);
    await expect(results(page).locator("h2")).toBeFocused();
    await expect(results(page).locator(".notes")).toContainText("Lookalike characters are a common phishing trick");
    for (const url of net.external) expect(url).not.toContain("а");
    await expectInert(page, net);
  });
});
