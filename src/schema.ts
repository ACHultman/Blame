import * as z from "zod/v4";

/**
 * Output shapes, defined once. The MCP server publishes these as each tool's
 * outputSchema, and the TypeScript types below are inferred from them, so the
 * two cannot drift.
 */

export const Confidence = z.enum(["high", "medium", "low"]);

export const ContactSchema = z.object({
  role: z
    .enum(["hosting_network_abuse", "registrar_abuse", "mail_network_abuse", "network_abuse"])
    .describe("Which party this is, relative to the thing that was looked up."),
  organization: z.string().optional(),
  emails: z.array(z.string()).describe("Abuse mailboxes, as published by the registry."),
  phones: z.array(z.string()),
  urls: z.array(z.string()).describe("Abuse web forms published in the registry record, if any."),
  report_here_for: z.string().describe("What kind of complaint belongs with this contact."),
  confidence: Confidence,
  confidence_note: z.string().optional(),
  source: z.string().describe("Where this contact was published. Usually an RDAP URL."),
});

export const NetworkSchema = z.object({
  handle: z.string().optional(),
  name: z.string().optional(),
  range: z.string().optional(),
  cidrs: z.array(z.string()),
  organization: z.string().optional(),
  country: z.string().optional(),
  type: z.string().optional(),
  registry_remarks: z.array(z.string()).describe("Free-text remarks in the registry record that mention abuse."),
  source: z.string(),
});

export const AsnSchema = z.object({
  number: z.number().int(),
  name: z.string().optional(),
  announced_prefix: z.string().optional(),
  source: z.string(),
});

export const AddressSchema = z.object({
  address: z.string(),
  role: z.enum(["queried", "web", "mail"]),
  hostname: z.string().optional().describe("The name that resolved to this address."),
  network: NetworkSchema.nullable(),
  asn: AsnSchema.nullable(),
});

export const DomainSchema = z.object({
  name: z.string(),
  registrar: z.string().optional(),
  registrar_iana_id: z.string().optional(),
  registered: z.string().optional(),
  expires: z.string().optional(),
  status: z.array(z.string()),
  nameservers: z.array(z.string()),
  registrant: z
    .object({
      name: z.string().optional(),
      organization: z.string().optional(),
      redacted: z.boolean(),
      individual: z
        .boolean()
        .optional()
        .describe("True when the record names what looks like a private person. Their name is deliberately not returned."),
    })
    .nullable()
    .describe("Null when neither the registry nor the registrar returned a registrant."),
  redacted_fields: z.array(z.string()),
  sources: z.array(z.string()),
});

export const FindingsSchema = z.object({
  query: z.object({
    input: z.string(),
    input_kind: z.enum(["domain", "ip", "email", "url"]),
    looked_up: z.string().describe("The hostname or IP address that was actually looked up."),
    registrable_domain: z.string().optional(),
    notes: z.array(z.string()),
  }),
  contacts: z.array(ContactSchema).describe("Who to report to, most useful first."),
  domain: DomainSchema.nullable(),
  addresses: z.array(AddressSchema),
  mail: z
    .object({
      mx: z.array(z.object({ host: z.string(), priority: z.number() })),
      provider: z.string().optional(),
      null_mx: z.boolean().describe("True when the domain publishes a null MX (RFC 7505): it accepts no mail at all."),
    })
    .nullable()
    .describe("Null when the MX lookup failed or was not applicable."),
  caveats: z.array(z.string()).describe("Limits on how far these findings can be trusted."),
  failed_lookups: z.array(z.object({ step: z.string(), reason: z.string() })),
  retrieved_at: z.string(),
});

export type Findings = z.infer<typeof FindingsSchema>;
export type ContactOut = z.infer<typeof ContactSchema>;
export type AddressOut = z.infer<typeof AddressSchema>;
export type NetworkOut = z.infer<typeof NetworkSchema>;
export type DomainOut = z.infer<typeof DomainSchema>;

export const HopSchema = z.object({
  index: z.number().int().describe("0 is the newest Received header (top of the message)."),
  from_host: z.string().optional().describe("What the sending server called itself. Unverified."),
  from_rdns: z
    .string()
    .optional()
    .describe("The reverse-DNS name the receiving server recorded for the connecting address, if it recorded one."),
  from_ip: z.string().optional().describe("The address the receiving server saw the connection come from."),
  by_host: z.string().optional(),
  timestamp: z.string().optional(),
  protocol: z.string().optional().describe('The "with" clause: ESMTPS, HTTPS, and so on.'),
  delay_seconds: z
    .number()
    .int()
    .optional()
    .describe("Seconds between the hop below this one and this one. Negative means the clocks disagree, or a line was invented."),
  ip_scope: z.enum(["public", "private", "none"]),
  trust: z
    .enum(["receiver", "assumed", "claimed"])
    .describe(
      "Who wrote this line. receiver: a server on the receiving side, so what it records was observed. assumed: " +
        "probably the receiving side, judged from reverse DNS. claimed: written before the hand-off, where a " +
        "sender can fabricate anything.",
    ),
});

export const HeaderAnalysisSchema = z.object({
  origin: z
    .object({
      ip: z.string(),
      basis: z.enum(["receiver_spf_record", "received_chain"]),
      explanation: z.string(),
      confidence: Confidence,
      reasoning: z.array(z.string()).describe("The steps that led to this address, in order."),
      alternatives: z
        .array(z.object({ ip: z.string(), condition: z.string() }))
        .describe("Other addresses the origin could be, each with what would have to be true."),
    })
    .nullable()
    .describe("Best estimate of the address that handed the message to the recipient's mail system."),
  hops: z.array(HopSchema),
  claimed: z.object({
    from: z.string().optional(),
    return_path: z.string().optional(),
    reply_to: z.string().optional(),
    subject: z.string().optional(),
    date: z.string().optional(),
    message_id: z.string().optional(),
    dkim_domains: z.array(z.string()),
  }),
  authentication: z.object({
    spf: z.string().optional(),
    dkim: z.string().optional(),
    dmarc: z.string().optional(),
    header: z.string().optional().describe("Which header the verdicts were read from."),
    stated_by: z.string().optional().describe("The server that says it ran the checks (the authserv-id)."),
    position: z
      .enum(["above_handoff", "at_handoff", "below_handoff", "unknown"])
      .optional()
      .describe("Where that header sits relative to the hand-off line. Only above it is out of a sender's reach."),
    written_by_receiver: z
      .boolean()
      .optional()
      .describe("False when the sender could have written the header. The verdicts are then claims, not results."),
    note: z.string().optional(),
    spf_checked: z.string().optional().describe("The envelope sender SPF was checked against (smtp.mailfrom)."),
    dkim_signed_by: z.string().optional().describe("The domain or identity the DKIM result is for."),
    dmarc_from: z.string().optional().describe("The From domain DMARC was evaluated for (header.from)."),
  }),
  warnings: z
    .array(z.string())
    .describe("Specific things in this message that are inconsistent or look arranged to mislead. Facts, not verdicts."),
  caveats: z.array(z.string()),
  next_step: z.string(),
});

export type HeaderAnalysis = z.infer<typeof HeaderAnalysisSchema>;
export type Hop = z.infer<typeof HopSchema>;

export const ReportSchema = z.object({
  to: z.array(z.string()).describe("Recipient addresses. Empty if no abuse mailbox could be found."),
  recipient: z
    .object({
      organization: z.string().optional(),
      role: z.string(),
      confidence: Confidence,
      source: z.string(),
      web_forms: z.array(z.string()),
    })
    .nullable(),
  other_recipients: z
    .array(z.object({ organization: z.string().optional(), emails: z.array(z.string()), when_to_use: z.string() }))
    .describe("Other parties worth a separate report."),
  subject: z.string(),
  body: z.string(),
  warnings: z.array(z.string()).describe("Problems to fix before sending."),
});

export type Report = z.infer<typeof ReportSchema>;
