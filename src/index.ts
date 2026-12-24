#!/usr/bin/env node
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { createServer, defaultDeps, VERSION } from "./server.js";

const arg = process.argv[2];
if (arg === "--version" || arg === "-v") {
  console.log(VERSION);
  process.exit(0);
}
if (arg === "--help" || arg === "-h") {
  console.log(
    [
      `blame-mcp ${VERSION}`,
      "",
      "An MCP server that works out who to yell at.",
      "It speaks MCP over stdio, so it is meant to be started by an MCP client, not by hand.",
      "",
      `  claude mcp add blame -- npx -y github:ACHultman/Blame#v${VERSION}`,
      "",
      "See https://github.com/ACHultman/Blame for other clients.",
    ].join("\n"),
  );
  process.exit(0);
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
console.error(`blame-mcp ${VERSION} listening on stdio`);

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, () => {
    void handle.close().finally(() => process.exit(0));
  });
}
