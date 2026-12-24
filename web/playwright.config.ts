import { defineConfig, devices } from "@playwright/test";

const PORT = Number(process.env["PORT"] ?? 4517);

// The built site, served locally at /Blame/ as it is on GitHub Pages. Every
// request to anywhere else is answered from recordings or refused by the test
// fixture in test/e2e/fixtures.ts, so these tests never touch a registry.
export default defineConfig({
  testDir: "test/e2e",
  globalSetup: "./test/e2e/global-setup.ts",
  outputDir: "test-results",
  fullyParallel: true,
  forbidOnly: Boolean(process.env["CI"]),
  retries: process.env["CI"] ? 1 : 0,
  reporter: process.env["CI"] ? [["list"], ["html", { open: "never", outputFolder: "playwright-report" }]] : [["list"]],
  use: { baseURL: `http://127.0.0.1:${PORT}/Blame/`, trace: "retain-on-failure" },
  webServer: { command: "node scripts/serve.mjs", url: `http://127.0.0.1:${PORT}/Blame/`, reuseExistingServer: !process.env["CI"], env: { PORT: String(PORT) } },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
    { name: "phone-chromium", use: { ...devices["Pixel 7"] } },
    { name: "phone-webkit", use: { ...devices["iPhone 14"] } },
    // Firefox has no mobile emulation in Playwright. A phone-sized viewport with touch is the nearest thing.
    { name: "phone-firefox", use: { ...devices["Desktop Firefox"], viewport: { width: 390, height: 780 }, hasTouch: true } },
  ],
});
