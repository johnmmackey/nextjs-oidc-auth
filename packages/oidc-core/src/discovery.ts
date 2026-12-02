import { OidcError } from "./errors.js";
import type { OidcDiscoveryMetadata } from "./types.js";

/** The fetch signature used throughout this package. */
export type FetchFn = typeof fetch;

/** Strip trailing slashes so issuer URLs compare and join consistently. */
export function normalizeIssuer(issuer: string): string {
  return issuer.replace(/\/+$/, "");
}

/**
 * Fetch and validate a provider's discovery document from
 * `${issuer}/.well-known/openid-configuration`.
 *
 * Validates that the document carries the endpoints this package needs and
 * that its `issuer` matches the configured issuer (a mismatch would mean
 * tokens and endpoints come from different providers).
 */
export async function fetchDiscoveryMetadata(
  issuer: string,
  fetchFn: FetchFn,
): Promise<OidcDiscoveryMetadata> {
  const normalizedIssuer = normalizeIssuer(issuer);
  const url = `${normalizedIssuer}/.well-known/openid-configuration`;

  let response: Response;
  try {
    response = await fetchFn(url, {
      headers: { Accept: "application/json" },
    });
  } catch (err) {
    throw new OidcError(
      `Failed to fetch OIDC discovery document from ${url}`,
      { cause: err },
    );
  }

  if (!response.ok) {
    throw new OidcError(
      `OIDC discovery failed with HTTP ${response.status} from ${url}`,
      { status: response.status },
    );
  }

  const metadata = (await response.json()) as OidcDiscoveryMetadata;

  for (const field of [
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
  ] as const) {
    if (typeof metadata[field] !== "string" || metadata[field] === "") {
      throw new OidcError(
        `OIDC discovery document from ${url} is missing ${field}`,
      );
    }
  }

  if (
    typeof metadata.issuer !== "string" ||
    normalizeIssuer(metadata.issuer) !== normalizedIssuer
  ) {
    throw new OidcError(
      `OIDC discovery issuer mismatch: expected ${normalizedIssuer}, got ${String(metadata.issuer)}`,
    );
  }

  return metadata;
}
