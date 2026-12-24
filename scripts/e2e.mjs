#!/usr/bin/env node
// End-to-end check against the real internet. Starts the built server as a
// child process, connects a real MCP client over stdio, and calls the tools
// with live targets. Not part of `npm test`: unit tests stay offline.
//
//   npm run e2e                     default targets
//   npm run e2e -- example.org      your own
//   npm run e2e -- --json 1.1.1.1   print structuredContent instead of text

import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

const args = process.argv.slice(2);
const json = args.includes("--json");
const command = process.env.BLAME_COMMAND;
const targets = args.filter((a) => !a.startsWith("--"));
if (targets.length === 0) targets.push("example.com", "1.1.1.1", "namecheap.com", "2606:4700:4700::1111", "10.0.0.1");

const transport = command
  ? new StdioClientTransport({ command: command.split(" ")[0], args: command.split(" ").slice(1), stderr: "inherit" })
  : new StdioClientTransport({
      command: process.execPath,
      args: [fileURLToPath(new URL("../dist/index.js", import.meta.url))],
      stderr: "inherit",
    });

const client = new Client({ name: "blame-e2e", version: "0.0.0" });
await client.connect(transport);

const server = client.getServerVersion();
console.log(`connected: ${server?.name} ${server?.version}, protocol ${client.getNegotiatedProtocolVersion?.() ?? "?"}`);

const { tools } = await client.listTools();
for (const tool of tools) {
  console.log(`tool: ${tool.name} ${JSON.stringify(tool.annotations)} outputSchema=${tool.outputSchema ? "yes" : "no"}`);
}

let failed = false;
for (const target of targets) {
  const started = Date.now();
  const result = await client.callTool({ name: "who_to_blame", arguments: { target } });
  const ms = Date.now() - started;
  console.log(`\n===== who_to_blame ${target}  (${ms} ms${result.isError ? ", isError" : ""}) =====`);
  if (json && result.structuredContent) console.log(JSON.stringify(result.structuredContent, null, 2));
  else for (const block of result.content) if (block.type === "text") console.log(block.text);
  if (!result.isError && !result.structuredContent) failed = true;
}

// The other two tools, once each. The headers are synthetic (.example names)
// apart from the public address, which has to be real to be looked up.
const headers = [
  "Received: from mail.bulk-sender.example (unknown [8.8.8.8])",
  "        by mx.receiver.example with ESMTPS id abc123; Tue, 01 Dec 2026 06:14:08 -0800 (PST)",
  "Received-SPF: softfail (mx.receiver.example: 8.8.8.8 is not permitted) client-ip=8.8.8.8;",
  "Received: from billing.bank.example (billing.bank.example [1.1.1.1]) by mail.bulk-sender.example; Tue, 1 Dec 2026 14:14:01 +0000",
  'From: "Your Bank" <billing@bank.example>',
  "Subject: Your account is limited",
].join("\n");

const parsed = await client.callTool({ name: "parse_email_headers", arguments: { headers } });
console.log(`\n===== parse_email_headers (synthetic headers${parsed.isError ? ", isError" : ""}) =====`);
for (const block of parsed.content) if (block.type === "text") console.log(block.text);
if (parsed.structuredContent?.origin?.ip !== "8.8.8.8") failed = true;

const draft = await client.callTool({
  name: "draft_abuse_report",
  arguments: {
    target: "bank.example",
    incident_type: "spam",
    summary: "End-to-end test of the report drafter. Not a real incident. Do not send.",
    evidence: { email_headers: headers, observed_at: ["2026-12-01T14:14:08Z"] },
  },
});
console.log(`\n===== draft_abuse_report (test data${draft.isError ? ", isError" : ""}) =====`);
for (const block of draft.content) if (block.type === "text") console.log(block.text);
if (draft.isError || !draft.structuredContent?.to?.length) failed = true;

await client.close();
process.exit(failed ? 1 : 0);
