import { TtlCache } from "./cache.js";
import { LookupError } from "./errors.js";
import { parseIp } from "./ip.js";

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export interface HttpOptions {
  fetch?: FetchLike;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  userAgent?: string;
  /** Per-attempt timeout. */
  timeoutMs?: number;
  /** Retries after the first attempt, for failures worth retrying. */
  maxRetries?: number;
  /** Minimum gap between requests to the same host. */
  minGapMs?: number;
  maxBodyBytes?: number;
}

export interface GetOptions {
  signal?: AbortSignal;
  /** Override the client's retry budget for this request. */
  maxRetries?: number;
  timeoutMs?: number;
  /** How long a successful response may be reused. */
  ttlMs?: number;
}

export interface JsonResponse {
  /** The URL that actually answered, after redirects. */
  url: string;
  body: unknown;
  /** When this copy was fetched from the network (ms since epoch). */
  fetchedAt: number;
}

const DEFAULT_TTL_MS = 60 * 60 * 1000;
const NOT_FOUND_TTL_MS = 5 * 60 * 1000;
const MAX_RETRY_AFTER_MS = 5_000;
const MAX_REDIRECTS = 4;
const RETRYABLE_STATUS = new Set([429, 502, 503, 504]);

/**
 * RDAP responses name other RDAP servers ("related" links), and we follow
 * them. Refuse anything that is not plainly a public HTTPS endpoint so that a
 * hostile registry record cannot point this process at something local.
 */
export function assertPublicHttpsUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new LookupError("blocked_url", `Not a valid URL: ${raw}`, { url: raw });
  }
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const blocked =
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    parseIp(host) !== null ||
    !host.includes(".") ||
    /(^|\.)(localhost|local|internal|lan|home\.arpa)$/i.test(host);
  if (blocked) {
    throw new LookupError("blocked_url", `Refusing to fetch ${url.origin}: not a public HTTPS host.`, { url: raw });
  }
  return url;
}

/**
 * A polite JSON-over-HTTPS client: per-host spacing, per-attempt timeouts,
 * bounded retries with backoff, and a small response cache. RDAP servers are
 * run by registries as a public service. This is how you stay welcome.
 */
export class HttpClient {
  private readonly fetchImpl: FetchLike;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;
  private readonly userAgent: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly minGapMs: number;
  private readonly maxBodyBytes: number;

  private readonly cache: TtlCache<JsonResponse | LookupError>;
  private readonly inFlight = new Map<string, Promise<JsonResponse>>();
  private readonly hostQueue = new Map<string, Promise<void>>();
  private readonly hostNextSlot = new Map<string, number>();

  constructor(options: HttpOptions = {}) {
    this.fetchImpl = options.fetch ?? ((url, init) => fetch(url, init));
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.now = options.now ?? Date.now;
    this.userAgent = options.userAgent ?? "blame-mcp (+https://github.com/ACHultman/Blame)";
    this.timeoutMs = options.timeoutMs ?? 6_000;
    this.maxRetries = options.maxRetries ?? 2;
    this.minGapMs = options.minGapMs ?? 250;
    this.maxBodyBytes = options.maxBodyBytes ?? 2 * 1024 * 1024;
    this.cache = new TtlCache(500, this.now);
  }

  async getJson(rawUrl: string, options: GetOptions = {}): Promise<JsonResponse> {
    const url = assertPublicHttpsUrl(rawUrl).toString();

    const cached = this.cache.get(url);
    if (cached instanceof LookupError) throw cached;
    if (cached) return cached;

    // Two tools asking the same question at once share one request.
    const pending = this.inFlight.get(url);
    if (pending) {
      try {
        return await pending;
      } catch (err) {
        // The shared request belongs to whoever started it, and so does its
        // abort signal. If they cancelled and this caller did not, that is
        // not this caller's answer. Ask again.
        const theirs = err instanceof LookupError && err.kind === "cancelled" && !options.signal?.aborted;
        if (!theirs) throw err;
        return this.getJson(rawUrl, options);
      }
    }

    const request = this.fetchWithRetries(url, options).finally(() => this.inFlight.delete(url));
    this.inFlight.set(url, request);
    return request;
  }

  private async fetchWithRetries(url: string, options: GetOptions): Promise<JsonResponse> {
    const maxRetries = options.maxRetries ?? this.maxRetries;
    let lastError: LookupError | undefined;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (options.signal?.aborted) break;
      if (attempt > 0) {
        const backoff = lastError?.retryAfterMs ?? 400 * 2 ** (attempt - 1);
        await this.sleep(backoff);
      }
      try {
        const response = await this.attempt(url, options);
        this.cache.set(url, response, options.ttlMs ?? DEFAULT_TTL_MS);
        return response;
      } catch (err) {
        const failure = toLookupError(err, url, options.signal);
        if (failure.kind === "not_found") {
          this.cache.set(url, failure, NOT_FOUND_TTL_MS);
          throw failure;
        }
        if (!failure.retryable) throw failure;
        lastError = failure;
      }
    }
    throw lastError ?? new LookupError("cancelled", `Lookup cancelled before ${hostOf(url)} answered.`, { url });
  }

  private async attempt(url: string, options: GetOptions): Promise<JsonResponse> {
    await this.waitForSlot(hostOf(url));

    const timeout = AbortSignal.timeout(options.timeoutMs ?? this.timeoutMs);
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;

    // Redirects are followed by hand so every hop gets the same scrutiny as
    // the first URL. rdap.org answers with a redirect to the real server.
    let currentUrl = url;
    let response: Response;
    for (let hop = 0; ; hop++) {
      response = await this.fetchImpl(currentUrl, {
        signal,
        redirect: "manual",
        headers: {
          accept: "application/rdap+json, application/json;q=0.8",
          "user-agent": this.userAgent,
        },
      });
      const location = response.status >= 300 && response.status < 400 ? response.headers.get("location") : null;
      if (!location) break;
      await response.body?.cancel();
      if (hop >= MAX_REDIRECTS) {
        throw new LookupError("bad_response", `${hostOf(url)} redirected too many times.`, { url });
      }
      currentUrl = assertPublicHttpsUrl(new URL(location, currentUrl).toString()).toString();
    }

    // A fetch that follows redirects itself (a browser's) says where it ended up.
    const finalUrl = response.url || currentUrl;
    if (response.status === 404) {
      await response.body?.cancel();
      throw new LookupError("not_found", `${hostOf(finalUrl)} has no record for this query (HTTP 404).`, {
        url: finalUrl,
        status: 404,
      });
    }
    if (!response.ok) {
      await response.body?.cancel();
      const kind = response.status === 429 ? "rate_limited" : "http_error";
      throw new LookupError(kind, `${hostOf(finalUrl)} answered HTTP ${response.status}.`, {
        url: finalUrl,
        status: response.status,
        retryable: RETRYABLE_STATUS.has(response.status),
        retryAfterMs: parseRetryAfter(response.headers.get("retry-after"), this.now()),
      });
    }

    const text = await readCapped(response, this.maxBodyBytes, finalUrl);
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      throw new LookupError("bad_response", `${hostOf(finalUrl)} did not return JSON.`, { url: finalUrl });
    }
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      throw new LookupError("bad_response", `${hostOf(finalUrl)} returned JSON that is not an object.`, { url: finalUrl });
    }
    return { url: finalUrl, body, fetchedAt: this.now() };
  }

  /**
   * Serializes request starts per host and keeps them at least minGapMs apart.
   * Different hosts do not wait on each other.
   */
  private async waitForSlot(host: string): Promise<void> {
    const previous = this.hostQueue.get(host) ?? Promise.resolve();
    const mine = previous.then(async () => {
      const wait = (this.hostNextSlot.get(host) ?? 0) - this.now();
      if (wait > 0) await this.sleep(wait);
      this.hostNextSlot.set(host, this.now() + this.minGapMs);
    });
    this.hostQueue.set(host, mine);
    await mine;
  }
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

function parseRetryAfter(header: string | null, now: number): number | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  const ms = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(header) - now;
  if (!Number.isFinite(ms) || ms <= 0) return undefined;
  return Math.min(ms, MAX_RETRY_AFTER_MS);
}

async function readCapped(response: Response, maxBytes: number, url: string): Promise<string> {
  const tooBig = () =>
    new LookupError("bad_response", `${hostOf(url)} sent more than ${maxBytes} bytes. Giving up on it.`, { url });
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel();
    throw tooBig();
  }
  if (!response.body) return "";

  const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
  const decoder = new TextDecoder();
  let received = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    received += value.byteLength;
    if (received > maxBytes) {
      await reader.cancel();
      throw tooBig();
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

function errorCode(err: unknown): string | undefined {
  const code = (err as { code?: unknown } | null | undefined)?.code;
  return typeof code === "string" && /^[A-Z][A-Z0-9_]{2,40}$/.test(code) ? code : undefined;
}

function toLookupError(err: unknown, url: string, callerSignal?: AbortSignal): LookupError {
  if (err instanceof LookupError) return err;
  const host = hostOf(url);
  const name = err instanceof Error ? err.name : "";
  if (callerSignal?.aborted) {
    return new LookupError("cancelled", `Lookup cancelled before ${host} answered.`, { url });
  }
  if (name === "TimeoutError" || name === "AbortError") {
    return new LookupError("timeout", `${host} did not answer in time.`, { url, retryable: true });
  }
  // The system's error code says why (ECONNREFUSED, ECONNRESET, a TLS code).
  // The exception's own message is not repeated: it is written for a log.
  const code = errorCode(err) ?? errorCode(err instanceof Error ? err.cause : undefined);
  return new LookupError("network_error", `Could not reach ${host}${code ? ` (${code})` : ""}.`, {
    url,
    retryable: true,
    cause: err,
  });
}
