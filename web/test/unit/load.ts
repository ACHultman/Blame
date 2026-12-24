import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type * as Bundle from "../../src/parity-entry.js";
import type * as Blame from "../../../src/blame.js";
import type * as Doh from "../../../src/doh.js";
import type * as Headers from "../../../src/headers.js";
import type * as Http from "../../../src/http.js";
import type * as BootstrapModule from "../../../src/rdap/bootstrap.js";
import type * as ReportModule from "../../../src/report.js";

const at = (path: string): string => new URL(path, import.meta.url).href;

/** The page's code, bundled: web/.build/engine.mjs is the same build the browser gets, unminified. */
export const bundle = (await import(/* @vite-ignore */ at("../../.build/engine.mjs"))) as typeof Bundle;

/** The server's code, compiled: the dist/ that `npx` runs. */
export const server = {
  ...((await import(/* @vite-ignore */ at("../../../dist/blame.js"))) as typeof Blame),
  ...((await import(/* @vite-ignore */ at("../../../dist/headers.js"))) as typeof Headers),
  ...((await import(/* @vite-ignore */ at("../../../dist/http.js"))) as typeof Http),
  ...((await import(/* @vite-ignore */ at("../../../dist/doh.js"))) as typeof Doh),
  ...((await import(/* @vite-ignore */ at("../../../dist/rdap/bootstrap.js"))) as typeof BootstrapModule),
  ...((await import(/* @vite-ignore */ at("../../../dist/report.js"))) as typeof ReportModule),
};

const headersDir = fileURLToPath(new URL("../../../test/fixtures/headers/", import.meta.url));

export interface HeaderCase {
  file: string;
  kind: string;
  story: string;
  origin: string | null;
  confidence?: "high" | "medium" | "low";
  innocent?: string;
  alternative?: string;
  warning?: string;
  authentication_written_by_receiver?: boolean;
}

export const headerCases = JSON.parse(readFileSync(`${headersDir}cases.json`, "utf8")) as HeaderCase[];
export const headerFiles = readdirSync(headersDir).filter((name) => name.endsWith(".txt"));
export const headerFixture = (file: string): string => readFileSync(`${headersDir}${file}`, "utf8");
