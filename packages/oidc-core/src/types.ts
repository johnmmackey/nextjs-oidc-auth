/** Configuration for an OIDC client. */
export interface OidcClientConfig {
  /**
   * The provider's issuer identifier, e.g. for Cognito
   * `https://cognito-idp.<region>.amazonaws.com/<userPoolId>`.
   * All endpoints are discovered from this value — there is deliberately
   * no domain configuration anywhere in this package.
   */
  issuer: string;
  /** The OAuth2 client ID. */
  clientId: string;
  /**
   * The OAuth2 client secret. Omit for public clients (e.g. SPAs), which
   * authenticate with PKCE alone.
   */
  clientSecret?: string;
  /** The registered redirect URI used for authorization-code flows. */
  redirectUri: string;
  /**
   * OAuth scopes to request. Accepts an array or a space-delimited string.
   * Defaults to `openid email profile`.
   */
  scopes?: string[] | string;
  /**
   * The `fetch` implementation to use for discovery, token, and JWKS
   * requests. Defaults to `globalThis.fetch`. Injectable for tests.
   */
  fetch?: typeof fetch;
}

/**
 * An OIDC discovery document (`/.well-known/openid-configuration`), with the
 * fields this package relies on typed and any additional provider fields
 * preserved.
 */
export interface OidcDiscoveryMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  end_session_endpoint?: string;
  revocation_endpoint?: string;
  [key: string]: unknown;
}

/** A token set returned by the token endpoint, in camelCase. */
export interface TokenSet {
  accessToken: string;
  idToken?: string;
  /**
   * The refresh token from this response. When the provider rotates refresh
   * tokens it returns the new one here; callers must persist the newest
   * value they receive. `undefined` means the provider did not issue a new
   * refresh token in this response (any previously held one remains valid).
   */
  refreshToken?: string;
  /** Token lifetime in seconds, when the provider reports it. */
  expiresIn?: number;
  tokenType?: string;
  scope?: string;
}

/** Verified ID-token claims. Standard claims are typed; the rest are open. */
export interface IdTokenClaims {
  sub: string;
  iss: string;
  aud: string | string[];
  exp: number;
  iat: number;
  [key: string]: unknown;
}
