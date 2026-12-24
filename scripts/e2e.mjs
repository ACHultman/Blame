#!/usr/bin/env node
// Offline end-to-end check of the built server over real stdio. It uses only
// the paths that need no network: the header parser, the refusals, and the
// protocol surface. CI runs it on every platform. `npm run e2e:live` is the
// one that looks things up.
//
//   npm run build && npm run e2e

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { auditor, connect, ENTRY } from "./lib/audit.mjs";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const failures = [];
function check(label, ok, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${label}${ok || detail === "" ? "" : `\n     ${detail}`}`);
  if (!ok) failures.push(label);
}

// --version and --help print and exit without starting a server.
const version = spawnSync(process.execPath, [ENTRY, "--version"], { encoding: "utf8" });
check("--version prints the package version", version.status === 0 && version.stdout.trim() === pkg.version, version.stdout);
const help = spawnSync(process.execPath, [ENTRY, "--help"], { encoding: "utf8" });
check("--help exits 0 and names the install command", help.status === 0 && help.stdout.includes("claude mcp add blame"));
const typo = spawnSync(process.execPath, [ENTRY, "--verison"], { encoding: "utf8" });
check("an unknown argument exits 2 with usage and starts nothing", typo.status === 2 && typo.stdout === "" && /unknown argument/.test(typo.stderr), typo.stderr);

const { client, transport } = await connect("blame-e2e");
const server = client.getServerVersion();
check("server reports the package version", server?.name === "blame" && server.version === pkg.version, JSON.stringify(server));

const { tools } = await client.listTools();
check(
  "lists three tools, each read-only with input and output schemas",
  tools.length === 3 && tools.every((t) => t.annotations?.readOnlyHint === true && t.inputSchema && t.outputSchema),
);
const call = auditor(client, tools);

const headers = [
  "Received: from mail.bulk-sender.example (unknown [8.8.8.8])",
  "        by mx.receiver.example with ESMTPS id abc123; Tue, 01 Dec 2026 06:14:08 -0800 (PST)",
  "Received-SPF: softfail (mx.receiver.example: 8.8.8.8 is not permitted) client-ip=8.8.8.8;",
  "Received: from billing.bank.example (billing.bank.example [1.1.1.1]) by mail.bulk-sender.example; Tue, 1 Dec 2026 14:14:01 +0000",
  'From: "Your Bank" <billing@bank.example>',
  "Subject: Your account is limited",
].join("\r\n");

const parsed = await call("parse_email_headers", { headers });
check("parse_email_headers: result matches its output schema", parsed.problems.length === 0, parsed.problems.join("; "));
check("parse_email_headers: finds the delivering address", parsed.result.structuredContent?.origin?.ip === "8.8.8.8");

const refused = await call("who_to_blame", { target: "192.168.1.1" });
check(
  "who_to_blame: a private address is a readable tool error",
  refused.result.isError === true && /private address \(RFC 1918\)/.test(refused.text) && refused.problems.length === 0,
  refused.problems.join("; ") || refused.text,
);

const metadata = await call("who_to_blame", { target: "http://169.254.169.254/latest/meta-data/" });
check("who_to_blame: a link-local URL is refused", metadata.result.isError === true && /link-local/.test(metadata.text), metadata.text);

const noEvidence = await call("draft_abuse_report", {
  target: "8.8.8.8",
  incident_type: "spam",
  summary: "End-to-end test. Not a real incident.",
  evidence: {},
});
check(
  "draft_abuse_report: refuses to draft without evidence",
  noEvidence.result.isError === true && /no evidence/.test(noEvidence.text),
  noEvidence.text,
);

// Arguments the schema rejects must come back as a tool error the model can
// read, not as a protocol error it never sees.
const invalid = await client
  .callTool({ name: "who_to_blame", arguments: { target: 42 } })
  .then((result) => ({ isError: result.isError === true, text: result.content.map((b) => b.text ?? "").join("") }))
  .catch((err) => ({ isError: false, text: `protocol error: ${String(err)}` }));
check("who_to_blame: schema-invalid arguments are a tool error naming the field", invalid.isError && /target/.test(invalid.text), invalid.text);

// Closing stdin is how a client says goodbye. The server has to leave.
const pid = transport.pid;
await client.close();
let gone = false;
for (let i = 0; i < 50 && !gone; i++) {
  await new Promise((resolve) => setTimeout(resolve, 100));
  try {
    process.kill(pid, 0);
  } catch {
    gone = true;
  }
}
check("server exits when the client disconnects", gone);

console.log(failures.length === 0 ? "\nAll offline end-to-end checks passed." : `\n${failures.length} check(s) failed.`);
// Not process.exit(): it can cut off output still on its way down a pipe.
process.exitCode = failures.length === 0 ? 0 : 1;
