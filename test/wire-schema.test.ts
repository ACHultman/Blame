import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it } from "vitest";
import { createServer } from "../src/server.js";
import { PHISH_VIA_GMAIL, VIA_OUTLOOK_NO_SPF } from "./samples.js";
import { RECORDED, fixture, world, type FakeDnsData, type TestWorld } from "./helpers.js";

// A valid-call audit. Every tool is called with valid arguments through a real
// MCP client, and each structuredContent is checked against the outputSchema
// the server published in tools/list. That is the JSON Schema a client sees,
// not the Zod object it was generated from, and the validator is Ajv in strict
// mode rather than anything the SDK ships.

type Schema = Record<string, unknown>;
type Args = Record<string, unknown>;

let closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(closers.map((close) => close()));
  closers = [];
});

async function connect(w: TestWorld): Promise<Client> {
  const client = new Client({ name: "wire-schema-test", version: "0.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([createServer(w.deps).connect(serverTransport), client.connect(clientTransport)]);
  closers.push(() => client.close());
  return client;
}

function compile(schema: unknown): ValidateFunction {
  return new Ajv2020({ strict: true, allErrors: true }).compile(schema as Schema);
}

/** Every object-typed node in a schema, with a path for error messages. */
function objectNodes(schema: unknown, path = "$", out: { path: string; node: Schema }[] = []) {
  if (typeof schema !== "object" || schema === null) return out;
  if (Array.isArray(schema)) {
    schema.forEach((item, i) => objectNodes(item, `${path}[${i}]`, out));
    return out;
  }
  const node = schema as Schema;
  if (node["type"] === "object") out.push({ path, node });
  for (const [key, value] of Object.entries(node)) {
    if (key === "properties" && typeof value === "object" && value !== null) {
      for (const [name, child] of Object.entries(value)) objectNodes(child, `${path}.${name}`, out);
    } else if (key === "items" || key === "anyOf" || key === "oneOf" || key === "allOf") {
      objectNodes(value, `${path}.${key}`, out);
    }
  }
  return out;
}

const DNS: FakeDnsData = {
  a: {
    "namecheap.com": ["104.19.250.10"],
    "login.namecheap.com": ["104.19.250.10"],
    "aspmx.l.google.com": ["8.8.8.8"],
    "totally-a-bank.pages.dev": ["104.19.250.10"],
    "denic.de": ["193.0.6.139"],
    "example.com": ["10.0.0.5"],
  },
  aaaa: { "namecheap.com": ["2606:4700:4700::1111"] },
  mx: {
    "namecheap.com": [{ exchange: "aspmx.l.google.com", priority: 10 }],
    "example.com": [{ exchange: "", priority: 0 }],
  },
};

const NO_CONTACTS = { ...fixture("ip-8.8.8.8.arin"), entities: [] };

const REPORT_BASE = {
  incident_type: "phishing",
  summary: "This page imitates our company login form and collects passwords.",
};

const CALLS: { tool: string; label: string; args: Args; routes?: typeof RECORDED }[] = [
  { tool: "who_to_blame", label: "domain with registrar, proxy, mail and IPv6", args: { target: "namecheap.com" } },
  { tool: "who_to_blame", label: "URL on a subdomain", args: { target: "https://login.namecheap.com/verify?id=7" } },
  { tool: "who_to_blame", label: "defanged URL", args: { target: "hxxps://namecheap[.]com/login" } },
  { tool: "who_to_blame", label: "email address", args: { target: "billing@namecheap.com" } },
  { tool: "who_to_blame", label: "customer name on a platform", args: { target: "totally-a-bank.pages.dev" } },
  { tool: "who_to_blame", label: "null MX and split-horizon DNS", args: { target: "example.com" } },
  { tool: "who_to_blame", label: "TLD with no RDAP service", args: { target: "denic.de" } },
  { tool: "who_to_blame", label: "unregistered domain", args: { target: "definitely-not-registered-blame-test.com" } },
  { tool: "who_to_blame", label: "IPv4 at APNIC with a registry remark", args: { target: "1.1.1.1" } },
  { tool: "who_to_blame", label: "IPv4 at ARIN", args: { target: "8.8.8.8" } },
  { tool: "who_to_blame", label: "IPv4 at RIPE", args: { target: "193.0.6.139" } },
  { tool: "who_to_blame", label: "IPv4 at AFRINIC, technical contact only", args: { target: "196.216.2.1" } },
  { tool: "who_to_blame", label: "IPv6", args: { target: "2606:4700:4700::1111" } },
  { tool: "who_to_blame", label: "address with no registry record", args: { target: "9.9.9.9" } },
  {
    tool: "who_to_blame",
    label: "network with no contacts at all",
    args: { target: "8.8.8.8" },
    routes: { ...RECORDED, "https://rdap.arin.net/registry/ip/8.8.8.8": NO_CONTACTS },
  },
  { tool: "parse_email_headers", label: "full headers with Received-SPF", args: { headers: PHISH_VIA_GMAIL } },
  { tool: "parse_email_headers", label: "Received chain only", args: { headers: VIA_OUTLOOK_NO_SPF } },
  { tool: "parse_email_headers", label: "no Received headers", args: { headers: "From: a@example.com\nSubject: hi\n" } },
  {
    tool: "draft_abuse_report",
    label: "phishing, all evidence fields, named reporter",
    args: {
      ...REPORT_BASE,
      target: "https://login.namecheap.com/verify",
      evidence: {
        urls: ["https://login.namecheap.com/verify?id=7"],
        observed_at: ["2026-12-01T14:05:00Z"],
        source_ips: ["8.8.8.8"],
        email_headers: PHISH_VIA_GMAIL,
        log_excerpt: "GET /verify?id=7 200",
      },
      reporter: { name: "Ada Example", organization: "Example Corp Security", email: "security@example.org" },
      send_to: "auto",
    },
  },
  {
    tool: "draft_abuse_report",
    label: "addressed to the registrar",
    args: { ...REPORT_BASE, target: "namecheap.com", evidence: { urls: ["https://namecheap.com/x"] }, send_to: "registrar" },
  },
  {
    tool: "draft_abuse_report",
    label: "addressed to the mail network",
    args: { ...REPORT_BASE, target: "namecheap.com", evidence: { urls: ["https://namecheap.com/x"] }, send_to: "mail" },
  },
  {
    tool: "draft_abuse_report",
    label: "spam with headers",
    args: {
      target: "service@paypal.com",
      incident_type: "spam",
      summary: "Unsolicited message impersonating PayPal.",
      evidence: { email_headers: PHISH_VIA_GMAIL },
    },
  },
  {
    tool: "draft_abuse_report",
    label: "scanning from an IP",
    args: {
      target: "8.8.8.8",
      incident_type: "scanning",
      summary: "Repeated connection attempts to closed ports.",
      evidence: { source_ips: ["8.8.8.8"], observed_at: ["2026-12-01T14:05:01Z"] },
      send_to: "hosting",
    },
  },
  {
    tool: "draft_abuse_report",
    label: "no recipient found",
    args: {
      target: "definitely-not-registered-blame-test.com",
      incident_type: "other",
      summary: "Something bad happened involving this name.",
      evidence: { urls: ["http://definitely-not-registered-blame-test.com/"] },
    },
  },
];

describe("published schemas", () => {
  it("compile under a strict validator and close every object", async () => {
    const client = await connect(world());
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(3);
    for (const tool of tools) {
      compile(tool.inputSchema);
      compile(tool.outputSchema);
      // An output object that tolerated unknown keys would let a field ship
      // without ever being declared. All of them refuse.
      const nodes = objectNodes(tool.outputSchema);
      expect(nodes.length).toBeGreaterThan(0);
      for (const { path, node } of nodes) {
        expect(node["additionalProperties"], `${tool.name} outputSchema at ${path}`).toBe(false);
      }
    }
  });

  it("the audit below reaches every tool", async () => {
    const client = await connect(world());
    const { tools } = await client.listTools();
    expect(new Set(CALLS.map((c) => c.tool))).toEqual(new Set(tools.map((t) => t.name)));
  });
});

describe("valid calls return what the output schema promises", () => {
  it.each(CALLS)("$tool: $label", async ({ tool, args, routes }) => {
    const client = await connect(world({ dns: DNS, ...(routes ? { routes } : {}) }));
    const { tools } = await client.listTools();
    const declared = tools.find((t) => t.name === tool);
    expect(declared).toBeDefined();

    const acceptsInput = compile(declared?.inputSchema);
    expect(acceptsInput(args), JSON.stringify(acceptsInput.errors)).toBe(true);

    const result = await client.callTool({ name: tool, arguments: args });
    expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
    expect(result.structuredContent).toBeDefined();

    const matchesOutput = compile(declared?.outputSchema);
    expect(matchesOutput(result.structuredContent), JSON.stringify(matchesOutput.errors, null, 2)).toBe(true);

    // Older clients read the text block. It must be there and say something.
    const text = (result.content as { type: string; text?: string }[]).find((block) => block.type === "text")?.text;
    expect(text?.length).toBeGreaterThan(20);
  });

  it("covers the optional and nullable branches, not just the easy shape", async () => {
    const seen = { nullDomain: false, domain: false, nullNetwork: false, nullAsn: false, asn: false };
    let nullOrigin = false;
    let nullRecipient = false;
    let nullMx = false;
    for (const { tool, args, routes } of CALLS) {
      const client = await connect(world({ dns: DNS, ...(routes ? { routes } : {}) }));
      const { structuredContent: s } = (await client.callTool({ name: tool, arguments: args })) as {
        structuredContent: Record<string, unknown>;
      };
      if (tool === "who_to_blame") {
        if (s["domain"] === null) seen.nullDomain = true;
        else seen.domain = true;
        for (const a of s["addresses"] as { network: unknown; asn: unknown }[]) {
          if (a.network === null) seen.nullNetwork = true;
          if (a.asn === null) seen.nullAsn = true;
          else seen.asn = true;
        }
        if ((s["mail"] as { null_mx?: boolean } | null)?.null_mx) nullMx = true;
      }
      if (tool === "parse_email_headers" && s["origin"] === null) nullOrigin = true;
      if (tool === "draft_abuse_report" && s["recipient"] === null) nullRecipient = true;
    }
    expect(seen).toEqual({ nullDomain: true, domain: true, nullNetwork: true, nullAsn: true, asn: true });
    expect({ nullOrigin, nullRecipient, nullMx }).toEqual({ nullOrigin: true, nullRecipient: true, nullMx: true });
  });
});
