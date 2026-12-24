import { Resolver } from "node:dns/promises";
import { orEmpty, type Dns } from "./dns.js";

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
