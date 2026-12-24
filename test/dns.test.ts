import { describe, expect, it } from "vitest";
import { orEmpty } from "../src/dns.js";
import { DnsError } from "../src/errors.js";

const coded = (code: string) => Object.assign(new Error(`queryA ${code} internal.corp.example`), { code });

describe("DNS answers and failures", () => {
  it("treats 'no such record' as an empty answer", async () => {
    for (const code of ["ENODATA", "ENOTFOUND", "NXDOMAIN"]) {
      expect(await orEmpty(Promise.reject(coded(code)))).toEqual([]);
    }
  });

  it("reports a resolver failure by its code, without the resolver's own message", async () => {
    const error = await orEmpty(Promise.reject(coded("ETIMEOUT"))).catch((err: unknown) => err);
    expect(error).toBeInstanceOf(DnsError);
    expect((error as DnsError).message).toBe("DNS lookup failed (ETIMEOUT)");
  });

  it("does not dress up an exception with no resolver code as a DNS failure", async () => {
    const bug = new TypeError("Cannot read properties of undefined (reading 'join')");
    await expect(orEmpty(Promise.reject(bug))).rejects.toBe(bug);
  });
});
