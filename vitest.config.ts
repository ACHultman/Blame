import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // Unit tests never touch the network. test/setup.ts makes that a hard failure
    // rather than a convention.
    setupFiles: ["test/setup.ts"],
  },
});
