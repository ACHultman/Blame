import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// The compiled server as a real child process, the way a client starts it.
// test/build.ts has already compiled it, so nothing here is skipped when dist/
// is missing. Everything a host depends on and an in-memory test cannot see is
// here: the shebang file, the arguments, what goes to stdout, and what happens
// when stdin closes. Only paths that need no network are used.
const BIN = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
  version: string;
};

const run = (...args: string[]) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", timeout: 10_000 });

describe("the command line", () => {
  it.each(["--version", "-v"])("%s prints the version, all of it, and exits 0", (flag) => {
    expect(run(flag)).toMatchObject({ status: 0, stdout: `${version}\n`, stderr: "" });
  });

  it.each(["--help", "-h"])("%s prints usage and exits 0", (flag) => {
    const help = run(flag);
    expect(help).toMatchObject({ status: 0, stderr: "" });
    expect(help.stdout).toContain(`blame-mcp ${version}`);
    expect(help.stdout).toContain("Usage: blame-mcp [--version | --help]");
    expect(help.stdout).toContain(`claude mcp add blame -- npx -y github:ACHultman/Blame#v${version}`);
    expect(help.stdout.endsWith("\n")).toBe(true);
  });

  // It used to start the server, which then sat on stdin for a client that
  // was never coming. From a terminal that is indistinguishable from a hang.
  it.each(["--verison", "serve", "-x"])("refuses the unknown argument %s with exit code 2 and usage", (arg) => {
    const result = run(arg);
    expect(result).toMatchObject({ status: 2, stdout: "" });
    expect(result.stderr).toContain(`blame-mcp: unknown argument "${arg}". Try --help.`);
    expect(result.stderr).toContain("Usage: blame-mcp [--version | --help]");
    expect(result.stderr).not.toContain("listening on stdio");
  });

  it("refuses an unknown argument even after a known one", () => {
    expect(run("--version", "--json")).toMatchObject({ status: 2, stdout: "" });
  });
});
