import { vi } from "vitest";

// Unit tests run against recorded fixtures. If anything reaches for the real
// network, fail loudly instead of quietly depending on someone's RDAP server.
vi.stubGlobal("fetch", (input: unknown) => {
  throw new Error(`Unit test tried to fetch ${String(input)}. Inject a fake instead.`);
});

vi.mock("node:dns/promises", () => ({
  Resolver: function Resolver() {
    throw new Error("Unit test tried to create a real DNS resolver. Inject a fake instead.");
  },
}));
