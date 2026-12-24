import { readFileSync } from "node:fs";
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
});
