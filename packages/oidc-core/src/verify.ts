import { createRemoteJWKSet, customFetch, jwtVerify } from "jose";
import type { FetchFn } from "./discovery.js";
import { OidcError } from "./errors.js";
import type { IdTokenClaims, OidcDiscoveryMetadata } from "./types.js";

/** A remote JWKS handle as produced by {@link createJwks}. */
export type JwksSet = ReturnType<typeof createRemoteJWKSet>;

/**
 * Create a remote JWKS set for the discovered `jwks_uri`. When the caller
 * injected a custom `fetch` into the client, JWKS retrieval uses it too.
 */
export function createJwks(
  metadata: OidcDiscoveryMetadata,
  fetchFn: FetchFn,
  useCustomFetch: boolean,
): JwksSet {
  const url = new URL(metadata.jwks_uri);
  if (useCustomFetch) {
    return createRemoteJWKSet(url, {
      [customFetch]: (fetchUrl, options) => fetchFn(fetchUrl, options),
    });
  }
  return createRemoteJWKSet(url);
}

/**
 * Verify an ID token's signature against the provider's JWKS and validate
 * its issuer, audience (the client ID), and expiry. Returns the claims.
 *
 * When `options.nonce` is given, the token's `nonce` claim must match it.
 */
export async function verifyIdToken(
  jwks: JwksSet,
  metadata: OidcDiscoveryMetadata,
  clientId: string,
  idToken: string,
  options: { nonce?: string } = {},
): Promise<IdTokenClaims> {
  let payload: Record<string, unknown>;
  try {
    const result = await jwtVerify(idToken, jwks, {
      issuer: metadata.issuer,
      audience: clientId,
    });
    payload = result.payload;
  } catch (err) {
    throw new OidcError(
      `ID token verification failed: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  if (options.nonce !== undefined && payload.nonce !== options.nonce) {
    throw new OidcError("ID token nonce mismatch");
  }

  return payload as IdTokenClaims;
}
