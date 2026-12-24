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
    const code = (err as { code?: unknown } | null | undefined)?.code;
    // An exception with no resolver code is not a DNS failure. Let it be reported as the bug it is.
    if (typeof code !== "string" || code === "") throw err;
    if (EMPTY_ANSWERS.has(code)) return [];
    throw new DnsError(code, { cause: err });
  }
}
