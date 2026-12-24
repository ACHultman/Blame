import { describe, expect, it } from "vitest";
import { LookupError } from "../src/errors.js";
import { HttpClient, assertPublicHttpsUrl } from "../src/http.js";
import { jsonResponse } from "./helpers.js";

const URL_A = "https://rdap.example.net/domain/a.com";

function client(handler: (url: string, init: RequestInit) => Promise<Response>, extra = {}) {
  const sleeps: number[] = [];
  const calls: string[] = [];
  let clock = 1_000_000;
  const http = new HttpClient({
    fetch: (url, init) => {
      calls.push(url);
      return handler(url, init);
    },
    sleep: async (ms) => {
      sleeps.push(ms);
      clock += ms;
    },
    now: () => clock,
    minGapMs: 0,
    ...extra,
  });
  return { http, sleeps, calls, advance: (ms: number) => (clock += ms) };
}

async function failure(promise: Promise<unknown>): Promise<LookupError> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof LookupError) return err;
    throw err;
  }
  throw new Error("expected a LookupError");
}

describe("HttpClient", () => {
  it("returns parsed JSON and identifies itself", async () => {
    let headers: Headers | undefined;
    const { http } = client(async (_url, init) => {
      headers = new Headers(init.headers);
      return jsonResponse({ ok: true });
    });
    const res = await http.getJson(URL_A);
    expect(res.body).toEqual({ ok: true });
    expect(headers?.get("accept")).toContain("application/rdap+json");
    expect(headers?.get("user-agent")).toContain("blame-mcp");
  });

  it("caches successes and expires them", async () => {
    const { http, calls, advance } = client(async () => jsonResponse({ n: 1 }));
    await http.getJson(URL_A);
    await http.getJson(URL_A);
    expect(calls).toHaveLength(1);
    advance(61 * 60 * 1000);
    await http.getJson(URL_A);
    expect(calls).toHaveLength(2);
  });

  it("shares one request between concurrent callers", async () => {
    const { http, calls } = client(async () => jsonResponse({ n: 1 }));
    await Promise.all([http.getJson(URL_A), http.getJson(URL_A), http.getJson(URL_A)]);
    expect(calls).toHaveLength(1);
  });

  it("reports 404 as not_found, does not retry it, and remembers it briefly", async () => {
    const { http, calls, sleeps } = client(async () => jsonResponse({ errorCode: 404 }, 404));
    expect((await failure(http.getJson(URL_A))).kind).toBe("not_found");
    expect((await failure(http.getJson(URL_A))).kind).toBe("not_found");
    expect(calls).toHaveLength(1);
    expect(sleeps).toEqual([]);
  });

  it("retries 503 with exponential backoff, then succeeds", async () => {
    let n = 0;
    const { http, calls, sleeps } = client(async () => (++n < 3 ? jsonResponse({}, 503) : jsonResponse({ ok: true })));
    expect((await http.getJson(URL_A)).body).toEqual({ ok: true });
    expect(calls).toHaveLength(3);
    expect(sleeps).toEqual([400, 800]);
  });

  it("gives up after the retry budget", async () => {
    const { http, calls } = client(async () => jsonResponse({}, 503));
    const err = await failure(http.getJson(URL_A));
    expect(err).toMatchObject({ kind: "http_error", status: 503 });
    expect(calls).toHaveLength(3);
  });

  it("honors Retry-After on 429, capped at five seconds", async () => {
    let n = 0;
    const { http, sleeps } = client(async () => {
      n++;
      if (n === 1) return jsonResponse({}, 429, { "retry-after": "2" });
      if (n === 2) return jsonResponse({}, 429, { "retry-after": "3600" });
      return jsonResponse({ ok: true });
    });
    await http.getJson(URL_A);
    expect(sleeps).toEqual([2000, 5000]);
  });

  it("does not retry a plain 400 or 403", async () => {
    const { http, calls } = client(async () => jsonResponse({}, 403));
    expect(await failure(http.getJson(URL_A))).toMatchObject({ kind: "http_error", status: 403, retryable: false });
    expect(calls).toHaveLength(1);
  });

  it("times out a server that never answers, retries, and says so", async () => {
    const { http, calls } = client(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            reject(init.signal?.reason as Error);
          });
        }),
      { timeoutMs: 15, maxRetries: 1 },
    );
    const err = await failure(http.getJson(URL_A));
    expect(err.kind).toBe("timeout");
    expect(err.message).toBe("rdap.example.net did not answer in time.");
    expect(calls).toHaveLength(2);
  });

  it("stops promptly when the caller cancels", async () => {
    const controller = new AbortController();
    const { http, calls } = client((_url, init) => {
      controller.abort();
      return Promise.reject(init.signal?.reason as Error);
    });
    expect((await failure(http.getJson(URL_A, { signal: controller.signal }))).kind).toBe("cancelled");
    expect(calls).toHaveLength(1);
  });

  it("retries connection failures", async () => {
    let n = 0;
    const { http } = client(async () => {
      if (++n === 1) throw new TypeError("fetch failed", { cause: new Error("ECONNRESET") });
      return jsonResponse({ ok: true });
    });
    expect((await http.getJson(URL_A)).body).toEqual({ ok: true });
  });

  it("names the system's error code for a connection failure, and not the exception's own words", async () => {
    const refused = Object.assign(new Error("connect ECONNREFUSED 203.0.113.7:443"), { code: "ECONNREFUSED" });
    const direct = client(async () => Promise.reject(refused), { maxRetries: 0 });
    expect((await failure(direct.http.getJson(URL_A))).message).toBe("Could not reach rdap.example.net (ECONNREFUSED).");

    const wrapped = client(async () => Promise.reject(new TypeError("fetch failed", { cause: refused })), { maxRetries: 0 });
    expect((await failure(wrapped.http.getJson(URL_A))).message).toBe("Could not reach rdap.example.net (ECONNREFUSED).");

    // No code, so nothing worth repeating. The original is kept as the cause, for a log.
    const bug = new TypeError("Cannot read properties of undefined (reading 'headers')");
    const coded = client(async () => Promise.reject(bug), { maxRetries: 0 });
    const error = await failure(coded.http.getJson(URL_A));
    expect(error.message).toBe("Could not reach rdap.example.net.");
    expect(error.cause).toBe(bug);
  });

  it("rejects non-JSON and non-object bodies", async () => {
    const html = client(async () => new Response("<html>maintenance</html>", { status: 200 }));
    expect((await failure(html.http.getJson(URL_A))).kind).toBe("bad_response");
    const array = client(async () => jsonResponse([1, 2, 3]));
    expect((await failure(array.http.getJson(URL_A))).kind).toBe("bad_response");
  });

  it("refuses oversized responses", async () => {
    const { http } = client(async () => jsonResponse({ blob: "x".repeat(5000) }), { maxBodyBytes: 1000 });
    const err = await failure(http.getJson(URL_A));
    expect(err.kind).toBe("bad_response");
    expect(err.message).toMatch(/more than 1000 bytes/);
  });

  it("follows redirects by hand and reports the final URL", async () => {
    const { http, calls } = client(async (url) =>
      url.startsWith("https://rdap.org/")
        ? new Response(null, { status: 302, headers: { location: "https://rdap.verisign.com/com/v1/domain/a.com" } })
        : jsonResponse({ ok: true }),
    );
    const res = await http.getJson("https://rdap.org/domain/a.com");
    expect(res.url).toBe("https://rdap.verisign.com/com/v1/domain/a.com");
    expect(calls).toEqual(["https://rdap.org/domain/a.com", "https://rdap.verisign.com/com/v1/domain/a.com"]);
  });

  it("will not follow a redirect to somewhere private", async () => {
    const { http, calls } = client(
      async () => new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } }),
    );
    expect((await failure(http.getJson(URL_A))).kind).toBe("blocked_url");
    expect(calls).toHaveLength(1);
  });

  it("gives up on redirect loops", async () => {
    const { http } = client(async () => new Response(null, { status: 302, headers: { location: URL_A } }));
    expect((await failure(http.getJson(URL_A))).message).toMatch(/redirected too many times/);
  });

  it("spaces out requests to the same host but not to different hosts", async () => {
    const { http, sleeps } = client(async () => jsonResponse({}), { minGapMs: 250 });
    await http.getJson("https://rdap.example.net/ip/1");
    await http.getJson("https://rdap.example.org/ip/1");
    expect(sleeps).toEqual([]);
    await http.getJson("https://rdap.example.net/ip/2");
    expect(sleeps).toEqual([250]);
  });
});

describe("assertPublicHttpsUrl", () => {
  it.each([
    "http://rdap.example.net/domain/a.com",
    "https://127.0.0.1/domain/a.com",
    "https://[::1]/x",
    "https://localhost/x",
    "https://rdap.internal/x",
    "https://user:pw@rdap.example.net/x",
    "file:///etc/passwd",
    "not a url",
  ])("blocks %s", (url) => {
    expect(() => assertPublicHttpsUrl(url)).toThrow(LookupError);
  });

  it("allows ordinary HTTPS", () => {
    expect(assertPublicHttpsUrl("https://rdap.verisign.com/com/v1/domain/a.com").hostname).toBe("rdap.verisign.com");
  });
});

describe("HttpClient: shared requests and cancellation", () => {
  it("does not hand one caller's cancellation to another caller waiting on the same URL", async () => {
    const first = new AbortController();
    let n = 0;
    let begun = () => {};
    const started = new Promise<void>((resolve) => (begun = resolve));
    const { http, calls } = client((_url, init) => {
      if (++n > 1) return Promise.resolve(jsonResponse({ ok: true }));
      begun();
      // The first request hangs until its own caller gives up.
      return new Promise((_resolve, reject) => {
        init.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason as Error);
        });
      });
    });

    const a = failure(http.getJson(URL_A, { signal: first.signal }));
    const b = http.getJson(URL_A);
    await started;
    first.abort();

    expect((await a).kind).toBe("cancelled");
    expect((await b).body).toEqual({ ok: true });
    expect(calls).toHaveLength(2);
  });

  it("still cancels a waiting caller that cancelled too", async () => {
    const both = new AbortController();
    let begun = () => {};
    const started = new Promise<void>((resolve) => (begun = resolve));
    const { http, calls } = client((_url, init) => {
      begun();
      return new Promise((_resolve, reject) => {
        init.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason as Error);
        });
      });
    });
    const a = failure(http.getJson(URL_A, { signal: both.signal }));
    const b = failure(http.getJson(URL_A, { signal: both.signal }));
    await started;
    both.abort();
    expect((await a).kind).toBe("cancelled");
    expect((await b).kind).toBe("cancelled");
    expect(calls).toHaveLength(1);
  });
});
