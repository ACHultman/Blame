import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { NOW, recordedFetch } from "../recorded.js";

/**
 * Before the browser tests: build the server and the site, then ask the
 * compiled server the questions the browser will be asked, against the same
 * recordings. The browser's answers are compared with these.
 */
export default async function setup(): Promise<void> {
  const root = fileURLToPath(new URL("../../../", import.meta.url));
  const web = fileURLToPath(new URL("../../", import.meta.url));
  execFileSync(process.execPath, [`${root}node_modules/typescript/bin/tsc`, "-p", "tsconfig.build.json"], { cwd: root, stdio: "inherit" });
  execFileSync(process.execPath, ["build.mjs"], { cwd: web, stdio: ["ignore", "ignore", "inherit"] });

  const load = (path: string): Promise<Record<string, any>> => import(pathToFileURL(`${root}dist/${path}`).href);
  const [{ whoToBlame }, { HttpClient }, { Bootstrap }, { DOH_RESOLVERS, dohDns }] = await Promise.all([load("blame.js"), load("http.js"), load("rdap/bootstrap.js"), load("doh.js")]);
  const expected: Record<string, unknown> = {};
  for (const target of ["8.8.8.8", "example.com"]) {
    const fetch = recordedFetch();
    const http = new HttpClient({ fetch, minGapMs: 0 });
    const findings = await whoToBlame(target, { http, bootstrap: new Bootstrap(http), dns: dohDns(DOH_RESOLVERS[0], { fetch }), now: () => NOW });
    delete findings.retrieved_at;
    expected[target] = findings;
  }
  mkdirSync(`${web}.build`, { recursive: true });
  writeFileSync(`${web}.build/expected.json`, JSON.stringify(expected, null, 1));
}
