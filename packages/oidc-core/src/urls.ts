import { OidcError } from "./errors.js";
import type { OidcDiscoveryMetadata } from "./types.js";

/** Client identity shared by the URL builders. */
export interface UrlBuilderClient {
  clientId: string;
  redirectUri: string;
}

export interface AuthorizationUrlOptions {
  state: string;
  codeChallenge: string;
  /** Optional OIDC nonce; providers echo it in the ID token. */
  nonce?: string;
  /** Space-delimited scope string. */
  scope: string;
  /** Extra provider-specific query parameters, applied last. */
  extraParams?: Record<string, string>;
}

/**
 * Build an authorization URL from the discovered `authorization_endpoint`
 * for an authorization-code flow with PKCE (S256).
 */
export function buildAuthorizationUrl(
  metadata: OidcDiscoveryMetadata,
  client: UrlBuilderClient,
  options: AuthorizationUrlOptions,
): URL {
  const url = new URL(metadata.authorization_endpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", client.clientId);
  url.searchParams.set("redirect_uri", client.redirectUri);
  url.searchParams.set("scope", options.scope);
  url.searchParams.set("state", options.state);
  if (options.nonce) url.searchParams.set("nonce", options.nonce);
  url.searchParams.set("code_challenge", options.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (options.extraParams) {
    for (const [key, value] of Object.entries(options.extraParams)) {
      url.searchParams.set(key, value);
    }
  }
  return url;
}

/**
 * Build a logout URL from the discovered `end_session_endpoint`.
 *
 * The endpoint always comes from the discovery document — never from
 * configuration — so the logout target follows the provider's actual
 * domain (custom or prefix) automatically.
 */
export function buildLogoutUrl(
  metadata: OidcDiscoveryMetadata,
  client: Pick<UrlBuilderClient, "clientId">,
  options: { logoutUri: string },
): URL {
  if (!metadata.end_session_endpoint) {
    throw new OidcError(
      "Cannot build a logout URL: the discovery document has no end_session_endpoint",
    );
  }
  const url = new URL(metadata.end_session_endpoint);
  url.searchParams.set("client_id", client.clientId);
  url.searchParams.set("logout_uri", options.logoutUri);
  return url;
}

export interface PasskeyAddUrlOptions {
  state: string;
  codeChallenge: string;
  /** Space-delimited scope string. */
  scope: string;
}

/**
 * Cognito helper: build the URL for the managed-login `/passkeys/add` trip.
 *
 * Cognito serves passkey enrolment from the same origin as its other
 * hosted-UI endpoints, so the URL is derived from the origin of the
 * discovered `end_session_endpoint` (falling back to the authorization
 * endpoint's origin). The trip is a fresh authorization-code + PKCE flow
 * against that path, after which the provider returns to `redirectUri`
 * with a code the caller exchanges like a sign-in callback.
 */
export function buildPasskeyAddUrl(
  metadata: OidcDiscoveryMetadata,
  client: UrlBuilderClient,
  options: PasskeyAddUrlOptions,
): URL {
  const reference = metadata.end_session_endpoint ?? metadata.authorization_endpoint;
  const url = new URL("/passkeys/add", new URL(reference).origin);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", client.clientId);
  url.searchParams.set("redirect_uri", client.redirectUri);
  url.searchParams.set("scope", options.scope);
  url.searchParams.set("state", options.state);
  url.searchParams.set("code_challenge", options.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url;
}
