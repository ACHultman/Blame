import { ask, expect, expectInert, input, lookUp, open, plan, results, shownJson, status, submit, test } from "./fixtures.js";

test.describe("looking something up", () => {
  test("loading the page contacts no one", async ({ page, net }) => {
    await open(page);
    await expect(plan(page)).toContainText("Nothing yet");
    expect(net.external).toEqual([]);
    expect(net.errors).toEqual([]);
    expect(await page.evaluate(() => ({ cookies: document.cookie, local: localStorage.length, session: sessionStorage.length }))).toEqual({ cookies: "", local: 0, session: 0 });
  });

  test("says who it will contact before it contacts them, then contacts only them", async ({ page, net }) => {
    await open(page);
    await ask(page, "1.1.1.1");
    await expect(plan(page)).toContainText("Reading this as an IP address, 1.1.1.1");
    await expect(plan(page).locator(".hosts").first().locator(".data")).toHaveText(["rdap.apnic.net", "cloudflare-dns.com"]);
    // Typing is not asking. Nothing has left the page yet.
    expect(net.external).toEqual([]);

    await submit(page);
    await expect(results(page).locator("h2")).toHaveText("Who is responsible for 1.1.1.1");
    await expect(results(page).locator("h2")).toBeFocused();
    expect(net.hosts()).toEqual(["cloudflare-dns.com", "rdap.apnic.net"]);
    await expect(results(page)).toContainText("helpdesk@apnic.net");
    await expect(results(page)).toContainText("AS13335");
    await expect(results(page).locator(".requests li")).toHaveCount(net.external.length);
    await expect(status(page)).toContainText(`${net.external.length} requests made`);
    await expectInert(page, net);
    expect(net.errors).toEqual([]);
  });

  test("the result in the browser is the server's result for the same answers", async ({ page }) => {
    const { readFileSync } = await import("node:fs");
    const expected = JSON.parse(readFileSync(new URL("../../.build/expected.json", import.meta.url), "utf8")) as Record<string, Record<string, unknown>>;
    await open(page);
    for (const target of ["8.8.8.8", "example.com"]) {
      await lookUp(page, target);
      await expect(results(page).locator("h2")).toContainText(target);
      const shown = await shownJson(page);
      delete shown["retrieved_at"];
      expect(shown).toEqual(expected[target]);
    }
  });

  test("a domain: registrar, hosting network, and where each was found", async ({ page, net }) => {
    await open(page);
    await ask(page, "https://example.com/login?session=1");
    await expect(plan(page)).toContainText("Reading this as a URL. I will look up example.com");
    await expect(plan(page).locator(".hosts").first().locator(".data")).toHaveText(["rdap.verisign.com", "cloudflare-dns.com"]);
    await expect(plan(page)).toContainText("nothing is sent to the address or site you are asking about");
    await submit(page);
    await expect(results(page).locator("h2")).toHaveText("Who is responsible for example.com");
    await expect(results(page).locator(".contact h4").first()).toContainText("Hosting network");
    await expect(results(page)).toContainText("abuse@cloudflare.com");
    await expect(results(page)).toContainText("How far to trust it");
    // The path and query of the URL went nowhere.
    expect(net.external.join(" ")).not.toContain("login");
    expect(net.external.join(" ")).not.toContain("session");
    for (const host of net.hosts()) expect(["cloudflare-dns.com", "rdap.verisign.com", "rdap.arin.net"]).toContain(host);
    await expectInert(page, net);
  });

  test("the resolver is the visitor's choice, and off means off", async ({ page, net }) => {
    await open(page);
    await page.getByLabel("Google").check();
    await ask(page, "8.8.8.8");
    await expect(plan(page).locator(".hosts").first().locator(".data")).toHaveText(["rdap.arin.net", "dns.google"]);
    await submit(page);
    await expect(results(page)).toContainText("network-abuse@google.com");
    expect(net.hosts()).toEqual(["dns.google", "rdap.arin.net"]);

    net.external.length = 0;
    await page.getByLabel("Off").check();
    await ask(page, "1.1.1.1");
    await expect(plan(page).locator(".hosts").first().locator(".data")).toHaveText(["rdap.apnic.net"]);
    await expect(plan(page)).toContainText("DNS is off");
    await submit(page);
    await expect(results(page)).toContainText("helpdesk@apnic.net");
    expect(net.hosts()).toEqual(["rdap.apnic.net"]);
    await expect(results(page).locator("#lookup-unchecked")).toBeVisible();
    await expect(results(page)).toContainText("DNS lookups are turned off");
    await expect(results(page).locator("pre.command")).toContainText("--tool-name who_to_blame --tool-arg target=1.1.1.1");
  });

  test("a second look at the same thing is answered from memory", async ({ page, net }) => {
    await open(page);
    await lookUp(page, "8.8.8.8");
    const first = net.external.length;
    expect(first).toBeGreaterThan(0);
    await lookUp(page, "8.8.8.8");
    expect(net.external.length).toBe(first);
    await expect(results(page).locator("#lookup-requests + p, section[aria-labelledby='lookup-requests'] p").first()).toHaveText("None.");
  });

  test("a registry that does not allow web pages is named before the lookup, and not contacted", async ({ page, net }) => {
    await open(page);
    await ask(page, "example.tz");
    await expect(plan(page)).toContainText("rdap.tznic.or.tz did not allow requests from web pages");
    await expect(plan(page).locator(".hosts").first().locator(".data")).toHaveText(["cloudflare-dns.com"]);
    await submit(page);
    await expect(results(page).locator("h2")).toBeFocused();
    expect(net.external.some((url) => url.includes("tznic"))).toBe(false);
    const unchecked = results(page).locator("section[aria-labelledby='lookup-unchecked']");
    await expect(unchecked).toContainText("rdap.tznic.or.tz");
    await expect(unchecked.locator("pre.command")).toHaveText(/^npx -y @modelcontextprotocol\/inspector --cli npx -y github:ACHultman\/Blame#v\d+\.\d+\.\d+ --method tools\/call --tool-name who_to_blame --tool-arg target=example\.tz$/);
    // npm 12 refuses the git spec without this flag, so the hint has to say so.
    await expect(unchecked).toContainText("On npm 12, add --allow-git=root after the second -y");
  });

  test("a registry whose answer the browser blocks (CORS) is reported, with the command that can ask it", async ({ page, net }) => {
    net.override("https://rdap.verisign.com/com/v1/domain/example.com", "no-cors");
    await open(page);
    await lookUp(page, "example.com");
    const unchecked = results(page).locator("section[aria-labelledby='lookup-unchecked']");
    await expect(unchecked).toContainText("rdap.verisign.com gave this page no readable answer");
    await expect(unchecked).toContainText("does not allow requests from web pages (CORS)");
    await expect(unchecked.locator("pre.command")).toContainText("target=example.com");
    // One attempt. A CORS refusal does not change on a retry.
    expect(net.external.filter((url) => url.includes("verisign"))).toHaveLength(1);
    // The rest of the answer still stands.
    await expect(results(page)).toContainText("abuse@cloudflare.com");
    await expect(results(page).locator(".requests")).toContainText("no readable answer");
  });

  test("a registry that is down is reported and the page stays usable", async ({ page, net }) => {
    net.override("https://rdap.arin.net/registry/ip/8.8.8.8", "refuse");
    await open(page);
    await lookUp(page, "8.8.8.8");
    await expect(results(page)).toContainText("I could not get the registry record for 8.8.8.8");
    await expect(results(page)).toContainText("I found no abuse contact");
    await lookUp(page, "1.1.1.1");
    await expect(results(page)).toContainText("helpdesk@apnic.net");
  });

  test("the page cannot reach a host outside its policy, even if asked to", async ({ page, net, browserName }) => {
    await open(page);
    const outcome = await page.evaluate(async () => {
      const violations: string[] = [];
      document.addEventListener("securitypolicyviolation", (event) => violations.push(event.effectiveDirective));
      let fetched = "blocked";
      try {
        await fetch("https://example.org/collect?x=1");
        fetched = "sent";
      } catch {
        // expected
      }
      let html = "unsupported";
      if ("trustedTypes" in window) {
        try {
          document.createElement("div").innerHTML = "<img src=x>";
          html = "parsed";
        } catch {
          html = "refused";
        }
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
      return { fetched, html, violations };
    });
    expect(outcome.fetched).toBe("blocked");
    expect(outcome.violations).toContain("connect-src");
    expect(net.external).toEqual([]);
    // Trusted Types: enforced wherever the browser has them.
    if (browserName === "chromium") expect(outcome.html).toBe("refused");
    else expect(["refused", "unsupported"]).toContain(outcome.html);
  });

  test("what is not an address, domain or URL is refused in plain words", async ({ page, net }) => {
    await open(page);
    for (const junk of ["127.0.0.1", "not a thing at all", "<script>alert(1)</script>", "javascript:alert(1)"]) {
      await input(page).fill(junk);
      await submit(page);
      await expect(status(page)).not.toBeEmpty();
      await expect(results(page)).toBeEmpty();
    }
    expect(net.external).toEqual([]);
    await expectInert(page, net);
  });

  test("works from the keyboard alone", async ({ page, browserName }) => {
    test.skip(browserName === "webkit", "Safari tabs to links and buttons only with a system setting Playwright does not control.");
    await open(page);
    await page.keyboard.press("Tab");
    await expect(page.locator(".skip")).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(input(page)).toBeFocused();
    await page.keyboard.type("8.8.8.8");
    await expect(plan(page)).toContainText("rdap.arin.net");
    await page.keyboard.press("Control+Enter");
    await expect(results(page).locator("h2")).toBeFocused();
    await expect(results(page).locator("h2")).toHaveText("Who is responsible for 8.8.8.8");
  });
});
