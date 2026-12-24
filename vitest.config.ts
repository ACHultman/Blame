import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // Unit tests never touch the network. test/setup.ts makes that a hard failure
    // rather than a convention.
    setupFiles: ["test/setup.ts"],
    // test/stdio.test.ts runs the compiled server, so compile it first. A
    // stdio test that skips itself when dist/ is missing never runs in CI.
    globalSetup: ["test/build.ts"],
    testTimeout: 20_000,
  },
});
