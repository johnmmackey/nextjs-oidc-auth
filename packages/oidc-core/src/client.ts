import {
  fetchDiscoveryMetadata,
  normalizeIssuer,
  type FetchFn,
} from "./discovery.js";
import { postTokenRequest } from "./tokens.js";
import type {
  IdTokenClaims,
  OidcClientConfig,
  OidcDiscoveryMetadata,
  TokenSet,
} from "./types.js";
import {
  buildAuthorizationUrl as buildAuthorizationUrlFromMetadata,
  buildLogoutUrl as buildLogoutUrlFromMetadata,
  buildPasskeyAddUrl as buildPasskeyAddUrlFromMetadata,
} from "./urls.js";
import {
  createJwks,
  verifyIdToken as verifyIdTokenWithJwks,
  type JwksSet,
} from "./verify.js";

export interface BuildAuthorizationUrlOptions {
  state: string;
  codeChallenge: string;
  nonce?: string;
  /** Scope override; defaults to the client's configured scopes. */
  scope?: string;
  /** Extra provider-specific query parameters, applied last. */
  extraParams?: Record<string, string>;
}

export interface ExchangeCodeOptions {
  code: string;
  codeVerifier: string;
}

export interface RefreshTokensOptions {
  refreshToken: string;
}

export interface VerifyIdTokenOptions {
  nonce?: string;
}

export interface BuildLogoutUrlOptions {
  /** Post-logout redirect URI registered with the provider. */
  logoutUri: string;
}

export interface BuildPasskeyAddUrlOptions {
  state: string;
  codeChallenge: string;
  /** Scope override; defaults to the client's configured scopes. */
  scope?: string;
}

/**
 * A framework-agnostic OIDC client. All endpoints come from the provider's
 * discovery document, fetched once and cached per client instance (a failed
 * fetch is not cached; the next call retries).
 */
export interface OidcClient {
  /** The (cached) discovery metadata for this client's issuer. */
  getDiscovery(): Promise<OidcDiscoveryMetadata>;
  /** Build an authorization-code + PKCE (S256) authorization URL. */
  buildAuthorizationUrl(options: BuildAuthorizationUrlOptions): Promise<URL>;
  /** Exchange an authorization code at the token endpoint. */
  exchangeCode(options: ExchangeCodeOptions): Promise<TokenSet>;
  /**
   * Exchange a refresh token at the token endpoint. When the provider
   * rotates refresh tokens, the returned set carries the new one in
   * `refreshToken` — always persist the newest value returned.
   */
  refreshTokens(options: RefreshTokensOptions): Promise<TokenSet>;
  /** Verify an ID token against the discovered JWKS. Returns its claims. */
  verifyIdToken(
    idToken: string,
    options?: VerifyIdTokenOptions,
  ): Promise<IdTokenClaims>;
  /**
   * Build a logout URL from the discovered `end_session_endpoint`.
   * There is no domain configuration: the target follows discovery.
   */
  buildLogoutUrl(options: BuildLogoutUrlOptions): Promise<URL>;
  /** Cognito helper: build the managed-login `/passkeys/add` trip URL. */
  buildPasskeyAddUrl(options: BuildPasskeyAddUrlOptions): Promise<URL>;
}

const DEFAULT_SCOPES = "openid email profile";

function normalizeScopes(scopes: string[] | string | undefined): string {
  if (Array.isArray(scopes)) return scopes.join(" ");
  return scopes ?? DEFAULT_SCOPES;
}

/** Create an OIDC client for one issuer/client pair. */
export function createOidcClient(config: OidcClientConfig): OidcClient {
  const issuer = normalizeIssuer(config.issuer);
  const fetchFn: FetchFn = config.fetch ?? globalThis.fetch;
  const scope = normalizeScopes(config.scopes);
  const urlClient = { clientId: config.clientId, redirectUri: config.redirectUri };
  const tokenAuth = {
    clientId: config.clientId,
    clientSecret: config.clientSecret,
  };

  // One discovery fetch per client instance; the promise is cached so
  // concurrent callers share it. A rejected promise is NOT cached: the
  // cache is cleared (if it still holds that same promise) so a transient
  // failure does not disable discovery for the life of the instance —
  // the next call retries the fetch. Successful results stay cached.
  let discoveryPromise: Promise<OidcDiscoveryMetadata> | null = null;
  function getDiscovery(): Promise<OidcDiscoveryMetadata> {
    if (!discoveryPromise) {
      const promise = fetchDiscoveryMetadata(issuer, fetchFn);
      discoveryPromise = promise;
      promise.catch(() => {
        if (discoveryPromise === promise) discoveryPromise = null;
      });
    }
    return discoveryPromise;
  }

  let jwks: JwksSet | null = null;
  async function getJwks(): Promise<JwksSet> {
    if (!jwks) {
      const metadata = await getDiscovery();
      jwks = createJwks(metadata, fetchFn, Boolean(config.fetch));
    }
    return jwks;
  }

  return {
    getDiscovery,

    async buildAuthorizationUrl(options) {
      const metadata = await getDiscovery();
      return buildAuthorizationUrlFromMetadata(metadata, urlClient, {
        state: options.state,
        codeChallenge: options.codeChallenge,
        nonce: options.nonce,
        scope: options.scope ?? scope,
        extraParams: options.extraParams,
      });
    },

    async exchangeCode(options) {
      const metadata = await getDiscovery();
      return postTokenRequest(metadata, fetchFn, tokenAuth, {
        grant_type: "authorization_code",
        code: options.code,
        redirect_uri: config.redirectUri,
        code_verifier: options.codeVerifier,
        client_id: config.clientId,
      });
    },

    async refreshTokens(options) {
      const metadata = await getDiscovery();
      return postTokenRequest(metadata, fetchFn, tokenAuth, {
        grant_type: "refresh_token",
        refresh_token: options.refreshToken,
        client_id: config.clientId,
      });
    },

    async verifyIdToken(idToken, options = {}) {
      const metadata = await getDiscovery();
      const jwksSet = await getJwks();
      return verifyIdTokenWithJwks(
        jwksSet,
        metadata,
        config.clientId,
        idToken,
        options,
      );
    },

    async buildLogoutUrl(options) {
      const metadata = await getDiscovery();
      return buildLogoutUrlFromMetadata(metadata, urlClient, options);
    },

    async buildPasskeyAddUrl(options) {
      const metadata = await getDiscovery();
      return buildPasskeyAddUrlFromMetadata(metadata, urlClient, {
        state: options.state,
        codeChallenge: options.codeChallenge,
        scope: options.scope ?? scope,
      });
    },
  };
}
