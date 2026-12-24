/**
 * An error whose message is written for the person at the other end of the
 * assistant. Tool handlers turn these into `isError` results verbatim.
 * Anything else that escapes is a bug and gets a generic message.
 */
export class UserError extends Error {
  override readonly name = "UserError";
}

export type LookupFailure =
  | "not_found"
  | "timeout"
  | "rate_limited"
  | "http_error"
  | "network_error"
  | "bad_response"
  | "blocked_url"
  | "cancelled";

export class LookupError extends Error {
  override readonly name = "LookupError";
  readonly url: string | undefined;
  readonly status: number | undefined;
  /** Worth another attempt: timeouts, connection failures, 429 and 5xx. */
  readonly retryable: boolean;
  /** The server's Retry-After, already clamped to something reasonable. */
  readonly retryAfterMs: number | undefined;

  constructor(
    readonly kind: LookupFailure,
    message: string,
    details: {
      url?: string;
      status?: number;
      retryable?: boolean;
      retryAfterMs?: number | undefined;
      cause?: unknown;
    } = {},
  ) {
    super(message, details.cause === undefined ? undefined : { cause: details.cause });
    this.url = details.url;
    this.status = details.status;
    this.retryable = details.retryable ?? false;
    this.retryAfterMs = details.retryAfterMs;
  }
}

/**
 * A DNS query that failed for a reason worth naming: a timeout, a refusal, a
 * broken resolver. The message carries the resolver's error code and nothing
 * else. "No such record" is not one of these: it is an answer.
 */
export class DnsError extends Error {
  override readonly name = "DnsError";

  constructor(
    readonly code: string,
    options?: ErrorOptions & { message?: string },
  ) {
    super(options?.message ?? `DNS lookup failed (${code || "unknown error"})`, options);
  }
}

/**
 * True for the failures this server expects and has written a sentence for:
 * bad input, a registry that said no, a resolver that timed out. Their
 * messages are safe and useful to show. Anything else is a bug.
 */
export function isExpected(err: unknown): err is UserError | LookupError | DnsError {
  return err instanceof UserError || err instanceof LookupError || err instanceof DnsError;
}

export const UNEXPECTED_STEP = "An unexpected error inside the server. The details are in its log (stderr), not here.";

/**
 * The reason to give for one failed step of a lookup. Expected failures are
 * already sentences. An unexpected one says whatever the exception said (a
 * path, a stack frame, "Cannot read properties of undefined"), which is no
 * use to a model and does not belong in a transcript: it is logged in full
 * to stderr and replaced by a fixed sentence.
 */
export function describeError(err: unknown, step = "a lookup"): string {
  if (isExpected(err)) return err.message;
  console.error(`blame-mcp: unexpected error in ${step}:`, err);
  return UNEXPECTED_STEP;
}
