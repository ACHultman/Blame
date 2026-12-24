#!/usr/bin/env node
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { createServer, defaultDeps, VERSION } from "./server.js";

const USAGE = "Usage: blame-mcp [--version | --help]";

const HELP = `blame-mcp ${VERSION}

An MCP server that works out who to yell at.
It speaks MCP over stdio, so it is meant to be started by an MCP client, not by hand.

${USAGE}

  claude mcp add blame -- npx -y github:ACHultman/Blame#v${VERSION}

It reads no configuration, no credentials and no environment variables of its own.
See https://github.com/ACHultman/Blame for other clients.
`;

function main(): void {
  const args = process.argv.slice(2);
  const [arg] = args;
  // An argument this does not know is refused. Starting anyway would leave a
  // typo waiting on stdin for a client that is not there, which looks like a hang.
  const unknown = args.find((a, i) => i > 0 || !["--version", "-v", "--help", "-h"].includes(a));
  if (unknown !== undefined) {
    process.stderr.write(`blame-mcp: unknown argument ${JSON.stringify(unknown)}. Try --help.\n${USAGE}\n`);
    process.exitCode = 2;
    return;
  }
  // No process.exit() after these: it can cut off output still on its way down a pipe.
  if (arg === "--version" || arg === "-v") {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (arg === "--help" || arg === "-h") {
    process.stdout.write(HELP);
    return;
  }

  // stdout belongs to the protocol. Anything a human should see goes to stderr.
  // One set of dependencies for the life of the process, so the cache and the
  // per-host rate limiter are shared by every request.
  const deps = defaultDeps();
  const handle = serveStdio(() => createServer(deps), {
    onerror: (error) => {
      console.error("blame-mcp:", error.message);
    },
  });

  // For a person pressing Ctrl-C. A client says goodbye by closing stdin.
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.once(signal, () => {
      void handle.close().finally(() => process.exit(0));
    });
  }

  console.error(`blame-mcp ${VERSION} listening on stdio`);
}

try {
  main();
} catch (error) {
  console.error(`blame-mcp: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
}
