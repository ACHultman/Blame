import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { VERSION } from "../src/server.js";

// One version number, written in three places and promised in a fourth.
// A release where they disagree is a release nobody can pin.
function read(name: string): string {
  return readFileSync(new URL(`../${name}`, import.meta.url), "utf8");
}

const pkg = JSON.parse(read("package.json")) as { version: string; mcpName: string; engines: { node: string } };
const registry = JSON.parse(read("server.json")) as {
  name: string;
  version: string;
  description: string;
  repository: { url: string; source: string };
};

describe("release metadata", () => {
  it("package.json, server.json and the running server agree on the version", () => {
    expect(VERSION).toBe(pkg.version);
    expect(registry.version).toBe(pkg.version);
  });

  it("server.json names the same registry entry as package.json", () => {
    expect(registry.name).toBe(pkg.mcpName);
    expect(registry.name).toBe("io.github.ACHultman/blame");
    expect(registry.repository).toMatchObject({ url: "https://github.com/ACHultman/Blame", source: "github" });
    // The registry rejects descriptions over 100 characters.
    expect(registry.description.length).toBeLessThanOrEqual(100);
  });

  it("the changelog has an entry for this version", () => {
    expect(read("CHANGELOG.md")).toContain(`## [${pkg.version}]`);
  });

  it("the README pins install commands to this version's tag", () => {
    const readme = read("README.md");
    expect(readme).toContain(`github:ACHultman/Blame#v${pkg.version}`);
    // No install command is left unpinned.
    expect(readme.match(/github:ACHultman\/Blame(?!#)/g) ?? []).toEqual([]);
  });

  // CI runs the same script as a step. This is the proof that it can say no.
  it("server.json passes the registry's schema, and the check rejects one that would not", () => {
    const script = fileURLToPath(new URL("../scripts/validate-server-json.mjs", import.meta.url));
    const validate = (file?: string) =>
      spawnSync(process.execPath, file ? [script, file] : [script], { encoding: "utf8" });
    expect(validate()).toMatchObject({ status: 0, stderr: "" });

    const dir = mkdtempSync(join(tmpdir(), "blame-server-json-"));
    try {
      const broken = join(dir, "server.json");
      writeFileSync(broken, JSON.stringify({ ...registry, name: "not a registry name", version: 1 }));
      const refused = validate(broken);
      expect(refused.status).toBe(1);
      expect(refused.stderr).toMatch(/\/name must match pattern/);
      expect(refused.stderr).toMatch(/\/version must be string/);

      writeFileSync(broken, JSON.stringify({ ...registry, $schema: "https://example.com/other.schema.json" }));
      expect(validate(broken).stderr).toMatch(/\$schema is/);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
    }
  });
});
