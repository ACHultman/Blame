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
    details: { url?: string; status?: number; retryable?: boolean; retryAfterMs?: number | undefined } = {},
  ) {
    super(message);
    this.url = details.url;
    this.status = details.status;
    this.retryable = details.retryable ?? false;
    this.retryAfterMs = details.retryAfterMs;
  }
}

export function describeError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}
