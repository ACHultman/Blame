// Builds the static site into web/dist. No framework and no plugins: esbuild
// bundles the TypeScript, and this script writes the page with a
// Content-Security-Policy generated from the same host list the code uses.
import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, gzipSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "dist");
const version = JSON.parse(readFileSync(join(here, "..", "package.json"), "utf8")).version;

function commit() {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA.slice(0, 12);
  try {
    return execFileSync("git", ["rev-parse", "--short=12", "HEAD"], { cwd: here, encoding: "utf8" }).trim();
  } catch {
    return "an unknown commit";
  }
}

const hashed = (name, ext, bytes) => `assets/${name}.${createHash("sha256").update(bytes).digest("hex").slice(0, 10)}.${ext}`;

const shared = { bundle: true, write: false, minify: true, target: ["es2022"], legalComments: "none", logLevel: "warning" };

const app = await build({
  ...shared,
  entryPoints: [join(here, "src/main.ts")],
  format: "esm",
  platform: "browser",
  loader: { ".txt": "text" },
  define: { __VERSION__: JSON.stringify(version), __COMMIT__: JSON.stringify(commit()) },
  metafile: true,
});
const css = await build({ ...shared, entryPoints: [join(here, "src/styles.css")] });

// The engine again, as a plain module for Node. The parity tests run this
// file, so what they compare with the server is the code the browser gets.
const engine = await build({ ...shared, minify: false, entryPoints: [join(here, "src/parity-entry.ts")], format: "esm", platform: "neutral" });

// The host list comes out of the bundled code, not out of a second copy of it.
const engineUrl = `data:text/javascript;base64,${Buffer.from(engine.outputFiles[0].contents).toString("base64")}`;
const { CONNECT_HOSTS } = await import(engineUrl);

const csp = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  `connect-src ${CONNECT_HOSTS.map((host) => `https://${host}`).join(" ")}`,
  "base-uri 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join("; ");

const js = app.outputFiles[0].contents;
const style = css.outputFiles[0].contents;
const jsPath = hashed("app", "js", js);
const cssPath = hashed("styles", "css", style);
const html = readFileSync(join(here, "src/index.html"), "utf8").replace("%CSP%", csp).replace("%CSS%", cssPath).replace("%JS%", jsPath);
if (/%[A-Z]+%/.test(html)) throw new Error("index.html still has a placeholder in it");

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "assets"), { recursive: true });
writeFileSync(join(out, jsPath), js);
writeFileSync(join(out, cssPath), style);
writeFileSync(join(out, "index.html"), html);
writeFileSync(join(out, "favicon.svg"), readFileSync(join(here, "src/favicon.svg")));
// GitHub Pages runs Jekyll over a site unless told not to.
writeFileSync(join(out, ".nojekyll"), "");
mkdirSync(join(here, ".build"), { recursive: true });
writeFileSync(join(here, ".build/engine.mjs"), engine.outputFiles[0].contents);
writeFileSync(join(here, ".build/csp.txt"), csp + "\n");

const kb = (n) => `${(n / 1024).toFixed(1)} kB`;
const rows = [["index.html", Buffer.from(html)], [jsPath, Buffer.from(js)], [cssPath, Buffer.from(style)], ["favicon.svg", readFileSync(join(here, "src/favicon.svg"))]];
let total = [0, 0, 0];
const lines = rows.map(([name, bytes]) => {
  const sizes = [bytes.length, gzipSync(bytes, { level: 9 }).length, brotliCompressSync(bytes).length];
  total = total.map((t, i) => t + sizes[i]);
  return `${name.padEnd(32)} ${kb(sizes[0]).padStart(9)} ${kb(sizes[1]).padStart(9)} gzip ${kb(sizes[2]).padStart(9)} brotli`;
});
lines.push(`${"total".padEnd(32)} ${kb(total[0]).padStart(9)} ${kb(total[1]).padStart(9)} gzip ${kb(total[2]).padStart(9)} brotli`);
lines.push(`connect-src allows ${CONNECT_HOSTS.length} hosts. The policy is ${kb(csp.length)} of index.html.`);
const report = lines.join("\n");
writeFileSync(join(here, ".build/sizes.txt"), report + "\n");
writeFileSync(join(here, ".build/meta.json"), JSON.stringify(app.metafile));
console.log(report);
