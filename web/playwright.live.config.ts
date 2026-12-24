import { defineConfig, devices } from "@playwright/test";

// The deployed site against the real registries. Not part of `npm test`:
// it depends on other people's servers, and it should be run rarely. One
// worker, no retries, a handful of lookups of well-known public addresses.
export default defineConfig({
  testDir: "test/live",
  outputDir: "test-results-live",
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 60_000,
  reporter: [["list"]],
  use: { baseURL: process.env["BLAME_URL"] ?? "https://achultman.github.io/Blame/" },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
    { name: "phone-webkit", use: { ...devices["iPhone 14"] } },
  ],
});
