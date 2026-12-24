import { Resolver } from "node:dns/promises";
import { DnsError } from "./errors.js";

export interface MxRecord {
  exchange: string;
  priority: number;
}

/** The slice of DNS this server needs. Tests supply a fake. */
export interface Dns {
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
  resolveMx(host: string): Promise<MxRecord[]>;
  resolveTxt(host: string): Promise<string[]>;
}

const EMPTY_ANSWERS = new Set(["ENODATA", "ENOTFOUND", "ENONAME", "NXDOMAIN"]);

/** "No such record" is an answer, not a failure. Everything else is a failure. */
export async function orEmpty<T>(query: Promise<T[]>): Promise<T[]> {
  try {
    return await query;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    // An exception with no resolver code is not a DNS failure. Let it be reported as the bug it is.
    if (typeof code !== "string" || code === "") throw err;
    if (EMPTY_ANSWERS.has(code)) return [];
    throw new DnsError(code, { cause: err });
  }
}

/**
 * Ordinary recursive lookups through the system's configured resolver. These
 * ask your resolver about the target. Nothing is sent to the target itself.
 */
export function systemDns(): Dns {
  const resolver = new Resolver({ timeout: 3_000, tries: 2 });
  return {
    resolve4: (host) => orEmpty(resolver.resolve4(host)),
    resolve6: (host) => orEmpty(resolver.resolve6(host)),
    resolveMx: (host) => orEmpty(resolver.resolveMx(host)),
    resolveTxt: async (host) => (await orEmpty(resolver.resolveTxt(host))).map((chunks) => chunks.join("")),
  };
}
