import { describe, expect, it } from "vitest";
import { cidrContains, parseCidr, parseIp, reverseLabels, specialPurpose } from "../src/ip.js";

const ip = (text: string) => {
  const parsed = parseIp(text);
  if (!parsed) throw new Error(`expected ${text} to parse`);
  return parsed;
};

describe("parseIp", () => {
  it("parses IPv4", () => {
    expect(ip("8.8.8.8")).toMatchObject({ version: 4, address: "8.8.8.8", value: 0x08080808n });
  });

  it("canonicalizes IPv6 per RFC 5952", () => {
    expect(ip("2606:4700:4700:0000:0000:0000:0000:1111").address).toBe("2606:4700:4700::1111");
    expect(ip("2001:DB8:0:0:1:0:0:1").address).toBe("2001:db8::1:0:0:1");
    expect(ip("::").address).toBe("::");
    expect(ip("2001:db8:0:1:1:1:1:1").address).toBe("2001:db8:0:1:1:1:1:1");
  });

  it("unwraps IPv4-mapped IPv6 into the IPv4 address it really is", () => {
    expect(ip("::ffff:8.8.8.8")).toMatchObject({ version: 4, address: "8.8.8.8" });
    expect(ip("::ffff:0808:0808")).toMatchObject({ version: 4, address: "8.8.8.8" });
  });

  it.each(["", "1.2.3", "256.1.1.1", "1.2.3.4.5", "example.com", "12345::1", "1::2::3", "fe80::1%eth0"])(
    "rejects %j",
    (text) => {
      expect(parseIp(text)).toBeNull();
    },
  );
});

describe("specialPurpose", () => {
  it.each([
    ["10.0.0.1", /private/],
    ["172.16.5.4", /private/],
    ["172.31.255.255", /private/],
    ["192.168.1.1", /private/],
    ["127.0.0.1", /loopback/],
    ["169.254.169.254", /link-local/],
    ["100.64.0.1", /carrier-grade NAT/],
    ["192.0.2.55", /documentation/],
    ["198.51.100.1", /documentation/],
    ["203.0.113.9", /documentation/],
    ["224.0.0.251", /multicast/],
    ["255.255.255.255", /reserved/],
    ["0.0.0.0", /this network/],
    ["::1", /loopback/],
    ["fe80::1", /link-local/],
    ["fd12:3456:789a::1", /unique local/],
    ["2001:db8::1", /documentation/],
    ["ff02::1", /multicast/],
    ["::ffff:10.0.0.1", /private/],
    ["4000::1", /global unicast/],
  ])("flags %s", (text, pattern) => {
    expect(specialPurpose(ip(text))).toMatch(pattern);
  });

  it.each(["1.1.1.1", "8.8.8.8", "172.32.0.1", "172.15.255.255", "100.63.255.255", "193.0.6.139", "2606:4700:4700::1111", "2a00:1450:4001::1"])(
    "lets %s through",
    (text) => {
      expect(specialPurpose(ip(text))).toBeNull();
    },
  );
});

describe("cidr", () => {
  it("matches inside and outside a prefix", () => {
    const cidr = parseCidr("172.16.0.0/12");
    if (!cidr) throw new Error("cidr");
    expect(cidrContains(cidr, ip("172.20.1.1"))).toBe(true);
    expect(cidrContains(cidr, ip("172.32.1.1"))).toBe(false);
    expect(cidrContains(cidr, ip("2001:db8::1"))).toBe(false);
  });

  it("rejects nonsense", () => {
    expect(parseCidr("10.0.0.0/33")).toBeNull();
    expect(parseCidr("10.0.0.0")).toBeNull();
    expect(parseCidr("wat/8")).toBeNull();
  });
});

describe("reverseLabels", () => {
  it("reverses octets for IPv4 and nibbles for IPv6", () => {
    expect(reverseLabels(ip("1.2.3.4"))).toBe("4.3.2.1");
    expect(reverseLabels(ip("2606:4700:4700::1111"))).toBe(
      "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2",
    );
  });
});
