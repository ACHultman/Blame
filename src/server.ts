import { createRequire } from "node:module";
import { McpServer, type CallToolResult } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { whoToBlame, type Deps } from "./blame.js";
import { systemDns } from "./dns-system.js";
import { isExpected } from "./errors.js";
import { analyzeHeaders } from "./headers.js";
import { HttpClient } from "./http.js";
import { pinnedFetch } from "./pinned.js";
import { Bootstrap } from "./rdap/bootstrap.js";
import { renderFindings, renderHeaderAnalysis, renderReport } from "./render.js";
import { draftAbuseReport } from "./report.js";
import { FindingsSchema, HeaderAnalysisSchema, ReportSchema } from "./schema.js";

const pkg = createRequire(import.meta.url)("../package.json") as { version: string };
export const VERSION = pkg.version;

export function defaultDeps(): Deps {
  const http = new HttpClient({
    // Connections are pinned to addresses that were checked. See pinned.ts.
    fetch: pinnedFetch(),
    userAgent: `blame-mcp/${VERSION} (+https://github.com/ACHultman/Blame)`,
  });
  return { http, bootstrap: new Bootstrap(http), dns: systemDns() };
}

/**
 * Expected failures (bad input, nothing to look up) become tool results with
 * isError set, so the model can read the explanation and recover. Per the MCP
 * spec, protocol errors are for malformed requests, not for "that IP is private".
 *
 * Their messages were written to be read and pass through as they are.
 * Anything else is a bug. What the exception says goes to stderr in full and
 * not to the model, which can do nothing with a path or a stack frame.
 */
function failure(err: unknown): CallToolResult {
  if (isExpected(err)) {
    return { isError: true, content: [{ type: "text", text: err.message }] };
  }
  console.error("blame-mcp: unexpected error:", err);
  return {
    isError: true,
    content: [
      { type: "text", text: "Something went wrong inside the server. The details are in its log (stderr), not here." },
    ],
  };
}

// Every tool here reads public data or rearranges text. None of them changes anything.
const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true } as const;

export function createServer(deps: Deps = defaultDeps()): McpServer {
  const server = new McpServer(
    { name: "blame", title: "Blame", version: VERSION },
    {
      instructions:
        "Blame finds who is responsible for a domain or IP address and how to report abuse to them. " +
        "Start with who_to_blame. For email, run parse_email_headers on the full headers first and look up the " +
        "origin IP it returns, because From addresses are forged. Use draft_abuse_report only with evidence the " +
        "user has actually provided. All lookups use public registration data (RDAP and DNS). Nothing here " +
        "connects to, scans, or probes the target.",
    },
  );

  server.registerTool(
    "who_to_blame",
    {
      title: "Who to blame",
      description:
        "Find who is responsible for a domain, IP address, email address, or URL, and where to send an abuse " +
        "report. Returns the registrar and its abuse contact (RDAP), the hosting network, its owner, ASN and " +
        "abuse contact (the regional internet registry's RDAP), and the mail provider (MX). Each fact carries " +
        "its source, and missing or redacted data is called out. Accepts defanged input such as " +
        "hxxps://evil[.]example/login. Rejects private and reserved addresses with an explanation. " +
        "Reads public registration data only and never contacts the target itself.",
      inputSchema: z.strictObject({
        target: z
          .string()
          .min(1)
          .max(2048)
          .describe("A domain (example.com), IPv4 or IPv6 address, email address, or URL. One target per call."),
      }),
      outputSchema: FindingsSchema,
      annotations: { ...READ_ONLY, openWorldHint: true },
    },
    async ({ target }, ctx) => {
      try {
        const findings = await whoToBlame(target, deps, ctx.mcpReq.signal);
        return { content: [{ type: "text", text: renderFindings(findings) }], structuredContent: findings };
      } catch (err) {
        return failure(err);
      }
    },
  );

  server.registerTool(
    "parse_email_headers",
    {
      title: "Parse email headers",
      description:
        "Work out which IP address actually delivered an email, from its raw headers. The From line is " +
        "sender-controlled and proves nothing, so this reads the Received chain from the top (the part the " +
        "recipient's own servers wrote), prefers the receiver's Received-SPF record when present, and marks " +
        "everything below the hand-off as forgeable. Returns the likely origin IP with a confidence level, each " +
        "hop, the claimed sender fields, and SPF/DKIM/DMARC verdicts. Runs locally and makes no network requests. " +
        "Pass the origin IP to who_to_blame next.",
      inputSchema: z.strictObject({
        headers: z
          .string()
          .min(1)
          .max(262_144)
          .describe('The raw header block, as shown by "Show original" or "View source". Body is ignored.'),
      }),
      outputSchema: HeaderAnalysisSchema,
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    ({ headers }) => {
      try {
        const analysis = analyzeHeaders(headers);
        return { content: [{ type: "text", text: renderHeaderAnalysis(analysis) }], structuredContent: analysis };
      } catch (err) {
        return failure(err);
      }
    },
  );

  server.registerTool(
    "draft_abuse_report",
    {
      title: "Draft abuse report",
      description:
        "Draft a factual abuse report addressed to the right recipient. Looks up the target the same way " +
        "who_to_blame does (results are cached, so calling both is cheap), picks the abuse contact, and lays out " +
        "the evidence you pass in. It only arranges evidence the user supplied: it adds nothing about the " +
        "incident, and refuses to draft if there is no evidence. For spam with email_headers, it addresses the " +
        "report to the network that actually sent the message. URLs are defanged in the output. Returns a draft " +
        "and a list of problems to fix first. It does not send anything.",
      inputSchema: z.strictObject({
        target: z.string().min(1).max(2048).describe("The domain, IP address, or URL being reported."),
        incident_type: z
          .enum(["phishing", "malware", "spam", "scanning", "brute_force", "other"])
          .describe("What kind of abuse this is. Sets the subject line and the requested action."),
        summary: z
          .string()
          .min(10)
          .max(4000)
          .describe("What happened, in the user's words and limited to what they observed. Used verbatim."),
        evidence: z
          .strictObject({
            urls: z.array(z.string().max(2048)).max(50).optional().describe("URLs involved. Defanged in the draft."),
            observed_at: z
              .array(z.string().max(64))
              .max(50)
              .optional()
              .describe("When it was observed. ISO 8601 with a timezone, e.g. 2026-03-01T14:05:00Z."),
            source_ips: z.array(z.string().max(64)).max(50).optional().describe("Attacking or sending IP addresses."),
            email_headers: z.string().max(262_144).optional().describe("Full raw email headers. Included verbatim."),
            log_excerpt: z.string().max(65_536).optional().describe("Relevant log lines. Included verbatim."),
          })
          .describe("Evidence supplied by the user. At least one field is required. Do not invent any."),
        reporter: z
          .strictObject({
            name: z.string().max(200).optional().describe("Name to sign the report with."),
            organization: z.string().max(200).optional().describe("Organisation the reporter is writing for, if any."),
            email: z.string().max(320).optional().describe("Address the recipient should reply to."),
          })
          .optional()
          .describe("Who is filing the report. Left as placeholders if omitted."),
        send_to: z
          .enum(["auto", "hosting", "registrar", "mail"])
          .optional()
          .describe(
            'Which party to address. "auto" (default) picks the one who can act fastest: the hosting network for ' +
              "a domain, the network operator for an IP.",
          ),
      }),
      outputSchema: ReportSchema,
      annotations: { ...READ_ONLY, openWorldHint: true },
    },
    async (input, ctx) => {
      try {
        const report = await draftAbuseReport(input, deps, ctx.mcpReq.signal);
        return { content: [{ type: "text", text: renderReport(report) }], structuredContent: report };
      } catch (err) {
        return failure(err);
      }
    },
  );

  return server;
}
