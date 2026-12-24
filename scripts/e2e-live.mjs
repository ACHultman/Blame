#!/usr/bin/env node
// End-to-end check against the real internet. Starts the built server as a
// child process, connects a real MCP client over stdio, and calls the tools
// with live targets. Every result is validated against the output schema the
// server published. Not part of `npm test`: unit tests stay offline.
//
//   npm run e2e:live                     default targets
//   npm run e2e:live -- example.org      your own
//   npm run e2e:live -- --json 1.1.1.1   print structuredContent instead of text
//   npm run e2e:live -- --quiet          one line per call

import { auditor, connect } from "./lib/audit.mjs";

const args = process.argv.slice(2);
const json = args.includes("--json");
const quiet = args.includes("--quiet");
const targets = args.filter((a) => !a.startsWith("--"));
// One address from each regional registry, a thin-registry domain, a domain
// under a TLD with no RDAP service, IPv6, and one refusal.
if (targets.length === 0) {
  targets.push(
    "example.com",
    "namecheap.com",
    "heise.de",
    "1.1.1.1",
    "8.8.8.8",
    "193.0.6.139",
    "196.216.2.1",
    "200.160.2.3",
    "2606:4700:4700::1111",
    "10.0.0.1",
  );
}

const { client } = await connect("blame-e2e-live");
const server = client.getServerVersion();
console.log(`connected: ${server?.name} ${server?.version}, protocol ${client.getNegotiatedProtocolVersion?.() ?? "?"}`);

const { tools } = await client.listTools();
for (const tool of tools) {
  console.log(`tool: ${tool.name} ${JSON.stringify(tool.annotations)} outputSchema=${tool.outputSchema ? "yes" : "no"}`);
}
const call = auditor(client, tools);

let failed = false;
async function run(name, toolArgs, label) {
  const started = Date.now();
  const { result, text, problems } = await call(name, toolArgs);
  const ms = Date.now() - started;
  const verdict = problems.length === 0 ? "schema ok" : `SCHEMA PROBLEM: ${problems.join("; ")}`;
  console.log(`\n===== ${name} ${label}  (${ms} ms${result.isError ? ", isError" : ""}, ${verdict}) =====`);
  if (!quiet) console.log(json && result.structuredContent ? JSON.stringify(result.structuredContent, null, 2) : text);
  if (problems.length > 0) failed = true;
  return result;
}

for (const target of targets) await run("who_to_blame", { target }, target);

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

const parsed = await run("parse_email_headers", { headers }, "(synthetic headers)");
if (parsed.structuredContent?.origin?.ip !== "8.8.8.8") failed = true;

const draft = await run(
  "draft_abuse_report",
  {
    target: "bank.example",
    incident_type: "spam",
    summary: "End-to-end test of the report drafter. Not a real incident. Do not send.",
    evidence: { email_headers: headers, observed_at: ["2026-12-01T14:14:08Z"] },
  },
  "(test data, spam)",
);
if (draft.isError || !draft.structuredContent?.to?.length) failed = true;

const phishing = await run(
  "draft_abuse_report",
  {
    target: "hxxps://namecheap[.]com/login",
    incident_type: "phishing",
    summary: "End-to-end test of the report drafter. Not a real incident. Do not send.",
    evidence: { urls: ["hxxps://namecheap[.]com/login"], observed_at: ["2026-12-01T14:14:08Z"] },
    reporter: { name: "E2E Test", email: "nobody@example.org" },
    send_to: "registrar",
  },
  "(test data, phishing, registrar)",
);
if (phishing.isError || phishing.structuredContent?.recipient?.role !== "registrar_abuse") failed = true;

await client.close();
console.log(failed ? "\nFAILED" : "\nAll live calls returned results matching their output schemas.");
process.exitCode = failed ? 1 : 0;
