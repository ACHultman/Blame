#!/usr/bin/env node
// Redraws the picture at the top of the README from a real lookup.
//
//   npm run build && npm run hero
//   npm run hero -- 8.8.8.8      a different target
//
// It starts the built server the way the end-to-end scripts do, calls
// who_to_blame once over stdio, checks the result against the output schema
// the server published, and draws the text that came back. Nothing is cut and
// nothing is reworded. Long lines are wrapped to the width of the picture. The
// colours are added here, since an MCP tool result has none: the call is bold,
// the confidence is green, amber or red, and the closing line is grey.
//
// Not checked in CI. The answer comes from live RDAP and DNS and ends with the
// time it was retrieved. Run it by hand when the report's wording changes,
// look at the result, and commit it.
import { fileURLToPath } from "node:url";

import { auditor, connect } from "./lib/audit.mjs";
import { prompt, styled, writeHero } from "./lib/terminal-svg.mjs";

const args = { target: process.argv[2] ?? "1.1.1.1" };

const { client } = await connect("blame-hero");
const { tools } = await client.listTools();
const { result, text, problems } = await auditor(client, tools)("who_to_blame", args);
await client.close();
if (result.isError || problems.length > 0) {
  console.error(result.isError ? text : problems.join("\n"));
  process.exit(1);
}

const RULES = [
  { re: /Confidence: (high)\b/, color: "green" },
  { re: /Confidence: (medium)\b/, color: "yellow" },
  { re: /Confidence: (low)\b/, color: "red" },
  { re: /^Retrieved .*$/, color: "muted" },
];

const first = result.structuredContent.contacts[0];
const ok = await writeHero({
  dir: fileURLToPath(new URL("../.github/readme", import.meta.url)),
  title: "blame",
  label: `The Blame MCP server answering who_to_blame for ${args.target}. It names who to report to${first ? `, starting with ${first.organization}` : ""}, with an abuse contact, what that contact is for, a confidence level and the source of each fact, then the network and ASN behind the address, and the caveats.`,
  build: () => [prompt(">", "who_to_blame", JSON.stringify(args)), ...text.trimEnd().split("\n").map((line) => styled(line, RULES))],
});
process.exitCode = ok ? 0 : 1;
