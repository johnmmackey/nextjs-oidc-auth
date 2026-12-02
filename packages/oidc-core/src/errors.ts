/**
 * Error raised for OIDC protocol failures.
 *
 * When the provider returns an OAuth2 error response (RFC 6749 §5.2), the
 * provider's `error` and `error_description` fields and the HTTP status are
 * preserved on the error instance so callers can branch on them.
 */
export class OidcError extends Error {
  /** The provider's OAuth2 `error` code, when one was returned. */
  readonly error?: string;
  /** The provider's OAuth2 `error_description`, when one was returned. */
  readonly errorDescription?: string;
  /** The HTTP status of the failed request, when applicable. */
  readonly status?: number;

  constructor(
    message: string,
    options: {
      error?: string;
      errorDescription?: string;
      status?: number;
      cause?: unknown;
    } = {},
  ) {
    super(message, { cause: options.cause });
    this.name = "OidcError";
    this.error = options.error;
    this.errorDescription = options.errorDescription;
    this.status = options.status;
  }
}
