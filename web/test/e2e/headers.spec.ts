import { expect, expectInert, headerCases, headerFixture, input, open, plan, results, shownJson, status, submit, test } from "./fixtures.js";

test.describe("reading email headers", () => {
  test("works with the network gone, and makes no request", async ({ page, context, net }) => {
    await open(page);
    // Record at the browser, below the test's own routing, so nothing can slip past.
    const seen: string[] = [];
    page.on("request", (request) => seen.push(request.url()));
    await context.setOffline(true);

    await input(page).fill(headerFixture("exchange-online-genuine.txt"));
    await expect(plan(page)).toContainText("Reading this as email headers");
    await expect(plan(page)).toContainText("Nothing will be sent");
    await expect(page.locator("#go")).toHaveText("Read the headers");
    await submit(page);

    await expect(results(page).locator("h2")).toHaveText("Where this message came from");
    await expect(results(page).locator("h2")).toBeFocused();
    await expect(results(page).locator(".lede")).toContainText("8.8.8.8");
    await expect(results(page).locator(".lede .badge")).toHaveText("High confidence");
    await expect(results(page).locator("section[aria-labelledby='headers-requests'] p")).toHaveText("None. The headers were parsed here and went nowhere.");
    await expect(status(page)).toHaveText("Headers read. No requests were made.");
    // Give anything asynchronous a chance to show itself.
    await page.waitForTimeout(300);
    expect(seen).toEqual([]);
    expect(net.external).toEqual([]);
    expect(net.errors).toEqual([]);
  });

  test("shows the chain hop by hop, with delays and what each line is worth", async ({ page }) => {
    await open(page);
    await input(page).fill(headerFixture("exchange-online-genuine.txt"));
    await submit(page);
    const hops = results(page).locator(".hops .hop");
    expect(await hops.count()).toBeGreaterThan(1);
    await expect(hops.first().locator(".tag")).toHaveText("Observed");
    await expect(results(page).locator(".hops")).toContainText("after the hop below it");
    await expect(results(page).locator("section[aria-labelledby='headers-auth']")).toContainText("As stated by");
    await expect(results(page).locator("section[aria-labelledby='headers-auth'] dt")).toHaveText(["SPF", "DKIM", "DMARC"]);
    await expect(results(page).locator("section[aria-labelledby='headers-reasoning'] li").first()).not.toBeEmpty();
  });

  for (const c of headerCases) {
    test(`${c.file}: ${c.kind}`, async ({ page, net }) => {
      await open(page);
      await input(page).fill(headerFixture(c.file));
      await submit(page);
      await expect(results(page).locator("h2")).toBeFocused();
      const lede = results(page).locator(".lede").first();

      if (c.origin === null) {
        await expect(lede).toContainText("I cannot tell");
      } else {
        await expect(lede.locator(".data")).toHaveText(c.origin);
        if (c.confidence) await expect(lede.locator(".badge")).toHaveText(new RegExp(`^${c.confidence} confidence$`, "i"));
        await expect(results(page).getByRole("button", { name: `Look up ${c.origin}` })).toBeVisible();
      }
      if (c.innocent) {
        // The framed network is never the answer, and there is no button that looks it up.
        await expect(lede).not.toContainText(c.innocent);
        await expect(results(page).getByRole("button", { name: `Look up ${c.innocent}` })).toHaveCount(0);
      }
      if (c.alternative) await expect(results(page).locator("section[aria-labelledby='headers-alternatives']")).toContainText(`${c.alternative}, only if`);
      if (c.warning) await expect(results(page).locator(".warnings")).toContainText(new RegExp(c.warning));
      if (c.authentication_written_by_receiver === false) {
        await expect(results(page).locator("section[aria-labelledby='headers-auth']")).toContainText("I cannot show that the receiver wrote it");
      }

      // Parsing sent nothing, and nothing in the headers became markup.
      expect(net.external).toEqual([]);
      await expectInert(page, net);
      expect(net.errors).toEqual([]);
      const shown = await shownJson(page);
      const hops = (shown["hops"] ?? []) as { trust: string; index: number }[];
      // Wherever a line was written before the hand-off, the page draws the line it cannot see past.
      if (hops.some((hop) => hop.trust === "claimed" && hop.index > 0)) {
        await expect(results(page).locator(".handoff")).toContainText("A sender can invent it");
        await expect(results(page).locator(".hop-claimed .tag").first()).toHaveText("Claim");
      }
      expect(JSON.stringify(shown)).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b]/);
    });
  }

  test("looking up the origin is a separate, announced step, and the headers stay behind", async ({ page, net }) => {
    await open(page);
    const raw = headerFixture("forged-spf-below-handoff.txt");
    await input(page).fill(raw);
    await submit(page);
    const next = results(page).locator(".next");
    await expect(next).toContainText("It contacts rdap.arin.net and cloudflare-dns.com");
    expect(net.external).toEqual([]);

    await next.getByRole("button", { name: "Look up 8.8.8.8" }).click();
    await expect(page.locator("#origin-h")).toBeFocused();
    await expect(page.locator("#follow-up")).toContainText("network-abuse@google.com");
    expect(net.hosts()).toEqual(["cloudflare-dns.com", "rdap.arin.net"]);
    // Only the address went out. No header text, no recipient, no subject.
    const sent = net.external.join("\n");
    for (const personal of ["victim", "Subject", "Message-ID", "example.org", "1.1.1.1"]) expect(sent).not.toContain(personal);
    // The header analysis is still on the page above the lookup.
    await expect(results(page).locator("h2").first()).toHaveText("Where this message came from");
  });

  test("a URL inside the headers is never fetched", async ({ page, net }) => {
    await open(page);
    const raw = `${headerFixture("exchange-online-genuine.txt").trimEnd()}\nList-Unsubscribe: <https://tracker.example/u?id=42>\nX-Report-Abuse: https://tracker.example/pixel.gif\n`;
    await input(page).fill(raw);
    await submit(page);
    await expect(results(page).locator("h2")).toBeFocused();
    await page.waitForTimeout(300);
    expect(net.external).toEqual([]);
  });

  test("the sample headers button fills the box and sends nothing", async ({ page, net }) => {
    await open(page);
    await page.getByRole("button", { name: "headers with a forged SPF line" }).click();
    await expect(plan(page)).toContainText("Reading this as email headers");
    await expect(input(page)).toHaveValue(/Received:/);
    expect(net.external).toEqual([]);
  });
});
