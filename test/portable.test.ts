import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// The web app runs the same analysis code as the server, in a browser, where
// there is no node:net, no Buffer and no process. These are the modules it
// starts from. Everything they import, and everything those import, has to be
// free of Node. The web build would also fail on a node: import, but only in
// the job that builds it. This fails wherever the unit tests run.
const ENTRY_POINTS = ["blame.ts", "headers.ts", "report.ts", "render.ts", "doh.ts", "text.ts", "input.ts", "http.ts", "rdap/bootstrap.ts", "dns.ts"];
// Node-only by design. Nothing the browser uses may import these.
const NODE_ONLY = ["index.ts", "server.ts", "pinned.ts", "dns-system.ts"];

const src = fileURLToPath(new URL("../src/", import.meta.url));

function importsOf(file: string): { local: string[]; packages: string[]; typeOnly: string[] } {
  const text = readFileSync(file, "utf8");
  const local: string[] = [];
  const packages: string[] = [];
  const typeOnly: string[] = [];
  for (const match of text.matchAll(/^(import|export)\s+(type\s+)?[^;]*?from\s+"([^"]+)";/gms)) {
    const [, , typeKeyword, specifier = ""] = match;
    if (typeKeyword) typeOnly.push(specifier);
    else if (specifier.startsWith(".")) local.push(resolve(dirname(file), specifier.replace(/\.js$/, ".ts")));
    else packages.push(specifier);
  }
  return { local, packages, typeOnly };
}

function closure(): Map<string, { packages: string[] }> {
  const seen = new Map<string, { packages: string[] }>();
  const queue = ENTRY_POINTS.map((name) => join(src, name));
  for (let file = queue.shift(); file !== undefined; file = queue.shift()) {
    if (seen.has(file)) continue;
    expect(existsSync(file), `${file} exists`).toBe(true);
    const { local, packages } = importsOf(file);
    seen.set(file, { packages });
    queue.push(...local);
  }
  return seen;
}

describe("the code shared with the web app", () => {
  const modules = closure();
  const names = [...modules.keys()].map((file) => relative(src, file).replaceAll("\\", "/")).sort();

  it("is the set of modules I think it is", () => {
    expect(names).toEqual([
      "asn.ts",
      "blame.ts",
      "cache.ts",
      "dns.ts",
      "doh.ts",
      "errors.ts",
      "headers.ts",
      "http.ts",
      "input.ts",
      "ip.ts",
      "providers.ts",
      "punycode.ts",
      "rdap/bootstrap.ts",
      "rdap/parse.ts",
      "render.ts",
      "report.ts",
      "text.ts",
    ]);
    for (const nodeOnly of NODE_ONLY) expect(names).not.toContain(nodeOnly);
  });

  it("imports nothing from Node and only tldts from npm", () => {
    for (const [file, { packages }] of modules) {
      expect(packages, relative(src, file)).toEqual(packages.filter((p) => p === "tldts"));
    }
  });

  it("uses no Node globals", () => {
    for (const file of modules.keys()) {
      const code = readFileSync(file, "utf8")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/\/\/.*$/gm, "");
      expect(code, relative(src, file)).not.toMatch(/\b(Buffer|process|require|__dirname|NodeJS)\b\s*[.(<[]/);
    }
  });

  it("takes zod only as types, so the schema library stays out of the page", () => {
    for (const file of modules.keys()) {
      const text = readFileSync(file, "utf8");
      expect(text, relative(src, file)).not.toMatch(/^import\s+(?!type\b)[^;]*from\s+"\.\/schema\.js";/m);
      expect(text, relative(src, file)).not.toMatch(/from\s+"zod/);
    }
  });
});
