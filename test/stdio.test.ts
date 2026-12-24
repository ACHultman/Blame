import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { describe, expect, it } from "vitest";
import { ERAS, type EraMode } from "./helpers.js";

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

async function connect(mode: EraMode): Promise<Client> {
  const client = new Client({ name: "stdio-test", version: "0.0.0" }, { versionNegotiation: { mode } });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [BIN], stderr: "ignore" }));
  return client;
}

const text = (result: { content: { type: string; text?: string }[] }): string =>
  result.content.map((block) => block.text ?? "").join("\n");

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

describe.each(ERAS)("the built server over stdio, $era", ({ mode, negotiated }) => {
  it("serves the session a host would have, without touching the network", async () => {
    const client = await connect(mode);
    try {
      expect(client.getNegotiatedProtocolVersion()).toBe(negotiated);
      expect(client.getServerVersion()).toMatchObject({ name: "blame", version });
      expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual([
        "who_to_blame",
        "parse_email_headers",
        "draft_abuse_report",
      ]);

      const headers = [
        "Received: from mail.bulk-sender.example (unknown [8.8.8.8])",
        "        by mx.receiver.example with ESMTPS id abc123; Tue, 01 Dec 2026 06:14:08 -0800 (PST)",
        'From: "Your Bank" <billing@bank.example>',
      ].join("\r\n");
      const parsed = await client.callTool({ name: "parse_email_headers", arguments: { headers } });
      expect(parsed.isError).toBeFalsy();
      expect(parsed.structuredContent).toMatchObject({ origin: { ip: "8.8.8.8" } });

      const refused = await client.callTool({ name: "who_to_blame", arguments: { target: "192.168.1.1" } });
      expect(refused.isError).toBe(true);
      expect(text(refused)).toMatch(/private address \(RFC 1918\)/);

      const misspelled = await client.callTool({ name: "parse_email_headers", arguments: { hedaers: headers } });
      expect(misspelled.isError).toBe(true);
      expect(text(misspelled)).toContain('Unrecognized key: "hedaers"');
    } finally {
      await client.close();
    }
  });
});

describe("the process", () => {
  it("writes only protocol messages to stdout, and exits when stdin closes", async () => {
    const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => (stdout += chunk));
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => (stderr += chunk));

    const request = {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "raw", version: "0" } },
    };
    child.stdin.write(`${JSON.stringify(request)}\n`);
    await once(child.stdout, "data");
    // Closing stdin is the transport's shutdown signal. No kill, no timeout.
    child.stdin.end();
    const [code] = (await once(child, "exit")) as [number | null];

    expect(code).toBe(0);
    const lines = stdout.split("\n").filter(Boolean);
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) expect(JSON.parse(line)).toMatchObject({ jsonrpc: "2.0" });
    expect(stderr).toContain(`blame-mcp ${version} listening on stdio`);
  });

  it.skipIf(process.platform === "win32")("closes cleanly on SIGTERM", async () => {
    const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "pipe"] });
    await once(child.stderr, "data");
    child.kill("SIGTERM");
    const [code, signal] = (await once(child, "exit")) as [number | null, string | null];
    expect({ code, signal }).toEqual({ code: 0, signal: null });
  });
});
