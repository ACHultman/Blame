import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FindingsSchema, ReportSchema } from "../src/schema.js";
import { createServer, VERSION } from "../src/server.js";
import { PHISH_VIA_GMAIL } from "./samples.js";
import { ERAS, world, type EraMode, type TestWorld } from "./helpers.js";

// The real server and a real MCP client, joined by an in-memory transport.
// It goes through serveStdio, the entry the real binary uses, so the choice of
// protocol era is under test too. Everything below goes through the protocol:
// schemas, validation, results. The whole suite runs once per era.
let closers: (() => Promise<void>)[] = [];

async function connectIn(mode: EraMode, w: TestWorld = world()): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const handle = serveStdio(() => createServer(w.deps), { transport: serverTransport });
  const client = new Client({ name: "test-client", version: "0.0.0" }, { versionNegotiation: { mode } });
  await client.connect(clientTransport);
  closers.push(async () => {
    await client.close();
    await handle.close();
  });
  return client;
}

afterEach(async () => {
  await Promise.all(closers.map((close) => close()));
  closers = [];
  vi.restoreAllMocks();
});

const REPORT = {
  target: "8.8.8.8",
  incident_type: "brute_force",
  summary: "Several hundred failed SSH logins from this address within ten minutes.",
  evidence: { observed_at: ["2026-12-01T14:05:00Z"] },
};

function text(result: { content: { type: string; text?: string }[] }): string {
  return result.content.map((block) => (block.type === "text" ? block.text : "")).join("\n");
}

describe.each(ERAS)("MCP server over $era", ({ mode, negotiated }) => {
  const connect = (w?: TestWorld) => connectIn(mode, w);

  it("negotiates the era it was asked for", async () => {
    const client = await connect();
    expect(client.getNegotiatedProtocolVersion()).toBe(negotiated);
  });

  it("identifies itself with the package version", async () => {
    const client = await connect();
    expect(client.getServerVersion()).toMatchObject({ name: "blame", version: VERSION });
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
    expect(client.getInstructions()).toMatch(/Nothing here connects to, scans, or probes the target/);
  });

  it("lists three read-only tools with input and output schemas", async () => {
    const client = await connect();
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toEqual(["who_to_blame", "parse_email_headers", "draft_abuse_report"]);
    for (const tool of tools) {
      expect(tool.description?.length).toBeGreaterThan(100);
      expect(tool.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true });
      expect(tool.inputSchema.type).toBe("object");
      expect(tool.outputSchema?.type).toBe("object");
    }
    const byName = Object.fromEntries(tools.map((t) => [t.name, t]));
    // Only the parser is closed-world: it never leaves the process.
    expect(byName["parse_email_headers"]?.annotations?.openWorldHint).toBe(false);
    expect(byName["who_to_blame"]?.annotations?.openWorldHint).toBe(true);
    expect(byName["who_to_blame"]?.inputSchema.required).toEqual(["target"]);
  });

  it("who_to_blame returns readable text and matching structured content", async () => {
    const client = await connect();
    const result = await client.callTool({ name: "who_to_blame", arguments: { target: "8.8.8.8" } });
    expect(result.isError).toBeFalsy();
    expect(text(result)).toContain("1. Network operator: Google LLC <network-abuse@google.com, +1-650-253-0000>");
    const findings = FindingsSchema.parse(result.structuredContent);
    expect(findings.contacts[0]?.emails).toEqual(["network-abuse@google.com"]);
  });

  it("explains a private address as a tool error the model can read, not a protocol error", async () => {
    const client = await connect();
    const result = await client.callTool({ name: "who_to_blame", arguments: { target: "10.0.0.1" } });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toBeUndefined();
    expect(text(result)).toMatch(/10\.0\.0\.1 is a private address \(RFC 1918\)/);
  });

  it("rejects arguments that do not match the schema", async () => {
    const client = await connect();
    const outcome = await client
      .callTool({ name: "who_to_blame", arguments: { target: 42 } })
      .then((result) => ({ isError: result.isError === true, text: text(result) }))
      .catch((err: unknown) => ({ isError: true, text: String(err) }));
    expect(outcome.isError).toBe(true);
    expect(outcome.text).toMatch(/target/);
  });

  // A misspelled parameter used to be dropped without a word: `hedaers` was
  // ignored and the call failed on the missing `headers`, or, for an optional
  // field, succeeded without it. Now the call is refused and the key is named.
  it.each([
    ["who_to_blame", { target: "8.8.8.8", targte: "1.1.1.1" }, "targte"],
    ["parse_email_headers", { headers: PHISH_VIA_GMAIL, hedaers: "x" }, "hedaers"],
    ["draft_abuse_report", { ...REPORT, sendto: "registrar" }, "sendto"],
    ["draft_abuse_report", { ...REPORT, evidence: { ...REPORT.evidence, url: ["https://x.example/"] } }, "url"],
    ["draft_abuse_report", { ...REPORT, reporter: { name: "A", org: "B" } }, "org"],
  ])("%s refuses a parameter it does not know and names it", async (name, args, key) => {
    const w = world();
    const client = await connect(w);
    const result = await client.callTool({ name, arguments: args });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toBeUndefined();
    expect(text(result)).toContain(`Unrecognized key: "${key}"`);
    // Refused before the handler ran: nothing was looked up.
    expect(w.fetch.calls).toEqual([]);
    expect(w.dns.queries).toEqual([]);
  });

  it("publishes additionalProperties: false on every object a caller can send", async () => {
    const client = await connect();
    const { tools } = await client.listTools();
    const open: string[] = [];
    const walk = (node: unknown, path: string): void => {
      if (typeof node !== "object" || node === null) return;
      if (Array.isArray(node)) { node.forEach((item, i) => { walk(item, `${path}[${i}]`); }); return; }
      const schema = node as Record<string, unknown>;
      if (schema["type"] === "object" && schema["additionalProperties"] !== false) open.push(path);
      for (const [key, value] of Object.entries(schema)) walk(value, `${path}.${key}`);
    };
    for (const tool of tools) walk(tool.inputSchema, tool.name);
    expect(open).toEqual([]);
  });

  it("parse_email_headers works without touching the network", async () => {
    const w = world();
    const client = await connect(w);
    const result = await client.callTool({ name: "parse_email_headers", arguments: { headers: PHISH_VIA_GMAIL } });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({ origin: { ip: "8.8.8.8", confidence: "high" } });
    expect(w.fetch.calls).toEqual([]);
    expect(w.dns.queries).toEqual([]);
  });

  it("draft_abuse_report reuses the cached lookup from who_to_blame", async () => {
    const w = world();
    const client = await connect(w);
    await client.callTool({ name: "who_to_blame", arguments: { target: "8.8.8.8" } });
    const before = w.fetch.calls.length;
    const result = await client.callTool({
      name: "draft_abuse_report",
      arguments: {
        target: "8.8.8.8",
        incident_type: "brute_force",
        summary: "Several hundred failed SSH logins from this address within ten minutes.",
        evidence: { observed_at: ["2026-12-01T14:05:00Z"], log_excerpt: "sshd[311]: Failed password for root from 8.8.8.8" },
      },
    });
    expect(result.isError).toBeFalsy();
    const report = ReportSchema.parse(result.structuredContent);
    expect(report.to).toEqual(["network-abuse@google.com"]);
    expect(text(result)).toMatch(/^To: network-abuse@google\.com\nSubject: Abuse report: repeated unauthorized login attempts/);
    expect(w.fetch.calls.length).toBe(before);
  });

  it("draft_abuse_report refuses politely when given no evidence", async () => {
    const client = await connect();
    const result = await client.callTool({
      name: "draft_abuse_report",
      arguments: { target: "8.8.8.8", incident_type: "spam", summary: "They sent me spam, I am sure of it.", evidence: {} },
    });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/ask them for it/);
  });
});
