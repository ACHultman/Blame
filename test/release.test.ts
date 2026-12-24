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

const pkg = JSON.parse(read("package.json")) as {
  name: string;
  version: string;
  mcpName: string;
  engines: { node: string };
  scripts: Record<string, string>;
};
const lock = JSON.parse(read("package-lock.json")) as { name: string; version: string };
const registry = JSON.parse(read("server.json")) as {
  name: string;
  version: string;
  description: string;
  repository: { url: string; source: string };
  packages: unknown[];
};

describe("release metadata", () => {
  it("package.json, server.json and the running server agree on the version", () => {
    expect(VERSION).toBe(pkg.version);
    expect(registry.version).toBe(pkg.version);
    expect(lock).toMatchObject({ name: pkg.name, version: pkg.version });
  });

  it("server.json points at this version's bundle on the GitHub Release", () => {
    // The release workflow builds exactly this file name and attaches it to exactly this tag.
    expect(registry.packages).toEqual([
      {
        registryType: "mcpb",
        identifier: `https://github.com/ACHultman/Blame/releases/download/v${pkg.version}/${pkg.name}-${pkg.version}.mcpb`,
        version: pkg.version,
        transport: { type: "stdio" },
      },
    ]);
  });

  it("the release workflow refuses a tag that is not this version, and publishes nowhere", () => {
    const workflow = read(".github/workflows/release.yml");
    expect(workflow).toContain(`want="v$(node -p "require('./package.json').version")"`);
    expect(workflow).toContain('test "${want}" = "${TAG}"');
    expect(workflow).toContain("node scripts/validate-server-json.mjs build/server.json");
    expect(workflow).not.toMatch(/npm publish|mcp-publisher/);
  });

  it("server.json names the same registry entry as package.json", () => {
    expect(registry.name).toBe(pkg.mcpName);
    expect(registry.name).toBe("io.github.ACHultman/blame");
    expect(registry.repository).toMatchObject({ url: "https://github.com/ACHultman/Blame", source: "github" });
    // The registry rejects descriptions over 100 characters.
    expect(registry.description.length).toBeLessThanOrEqual(100);
  });

  it("audits with the same mcp-pedant release in CI and in `npm run pedant`", () => {
    // Dependabot moves the pin in the workflow. It cannot see the one in a script string.
    const inCi = /ACHultman\/mcp-pedant@[0-9a-f]{40} # (v[\d.]+)/.exec(read(".github/workflows/ci.yml"))?.[1];
    const inScript = /ACHultman\/mcp-pedant#(v[\d.]+)/.exec(pkg.scripts["pedant"] ?? "")?.[1];
    expect(inCi).toBeTruthy();
    expect(inScript).toBe(inCi);
    expect(pkg.scripts["pedant"]).toContain("--fail-on low");
    expect(read(".github/workflows/ci.yml")).toContain("fail-on: low");
  });

  it("is not set up to publish to npm from anywhere", () => {
    // The package installs from GitHub. `"private": true` is gone because nothing
    // needed it, not because anything publishes: no script, hook or workflow does.
    const manifest = JSON.parse(read("package.json")) as Record<string, unknown>;
    expect(manifest["publishConfig"]).toBeUndefined();
    expect(Object.entries(pkg.scripts).filter(([name, script]) => /publish/.test(name + script))).toEqual([]);
    for (const workflow of ["ci.yml", "release.yml"]) {
      expect(read(`.github/workflows/${workflow}`)).not.toMatch(/npm publish|NODE_AUTH_TOKEN|NPM_TOKEN/);
    }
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
