import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/** Runs once before the unit tests: build the site, so the tests read the bundle that ships. */
export default function build(): void {
  const web = fileURLToPath(new URL("..", import.meta.url));
  execFileSync(process.execPath, ["build.mjs"], { cwd: web, stdio: ["ignore", "ignore", "inherit"] });
}
