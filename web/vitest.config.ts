import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/unit/**/*.test.ts"],
    // Same rule as the server's tests: a unit test that reaches the real network fails.
    setupFiles: ["../test/setup.ts"],
    // The parity tests compare the page's bundle with the compiled server, so both are built first.
    globalSetup: ["../test/build.ts", "test/build.ts"],
    testTimeout: 20_000,
  },
});
