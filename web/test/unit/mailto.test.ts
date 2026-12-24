import { describe, expect, it } from "vitest";
import { bundle } from "./load.js";

const { mailtoLink } = bundle;

describe("the mailto link", () => {
  it("carries recipient, subject and body, each percent-encoded", () => {
    const link = mailtoLink(["abuse@example.net"], "Abuse report: phishing & more", "Line one\nLine two?x=1&y=2");
    expect(link.href).toBe("mailto:abuse%40example.net?subject=Abuse%20report%3A%20phishing%20%26%20more&body=Line%20one%0ALine%20two%3Fx%3D1%26y%3D2");
    expect(link.bodyOmitted).toBe(false);
  });

  it("leaves out anything that is not plainly an address", () => {
    const link = mailtoLink(["abuse@example.net?bcc=victim@example.org", "a@b.example,c@d.example", "abuse@example.net\r\nBcc: x@y.example", "ok@example.org"], "s", "b");
    expect(link.href).toBe("mailto:ok%40example.org?subject=s&body=b");
    expect(link.refused).toHaveLength(3);
  });

  it("gives no link when no address survives", () => {
    expect(mailtoLink(["javascript:alert(1)"], "s", "b").href).toBeNull();
    expect(mailtoLink([], "s", "b").href).toBeNull();
  });

  it("drops the body, and says so, when the link would be too long for mail clients", () => {
    const link = mailtoLink(["abuse@example.net"], "Subject", "x".repeat(5_000));
    expect(link.bodyOmitted).toBe(true);
    expect(link.href?.length).toBeLessThan(1_900);
    expect(link.href).toContain("Paste%20the%20drafted%20report");
  });
});
