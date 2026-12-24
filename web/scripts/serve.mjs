// A static file server for web/dist, for local runs and Playwright. Mounted
// at /Blame/ like the real site, so relative URLs are tested as deployed.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "dist");
const port = Number(process.env.PORT ?? 4517);
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml" };

createServer((req, res) => {
  const path = new URL(req.url ?? "/", "http://localhost").pathname;
  if (!path.startsWith("/Blame/")) {
    res.writeHead(path === "/Blame" ? 301 : 404, path === "/Blame" ? { location: "/Blame/" } : {}).end();
    return;
  }
  const file = normalize(join(root, path.slice("/Blame/".length) || "index.html"));
  if (!file.startsWith(root)) {
    res.writeHead(403).end();
    return;
  }
  readFile(file).then(
    (body) => res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream", "cache-control": "no-store" }).end(body),
    () => res.writeHead(404).end("not found"),
  );
}).listen(port, "127.0.0.1", () => {
  console.log(`http://127.0.0.1:${port}/Blame/`);
});
