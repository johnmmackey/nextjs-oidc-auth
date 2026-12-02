export { createOidcClient } from "./client.js";
export type {
  BuildAuthorizationUrlOptions,
  BuildLogoutUrlOptions,
  BuildPasskeyAddUrlOptions,
  ExchangeCodeOptions,
  OidcClient,
  RefreshTokensOptions,
  VerifyIdTokenOptions,
} from "./client.js";

export { OidcError } from "./errors.js";

export type {
  IdTokenClaims,
  OidcClientConfig,
  OidcDiscoveryMetadata,
  TokenSet,
} from "./types.js";

export {
  calculatePkceChallenge,
  generateNonce,
  generatePkce,
  generateState,
} from "./pkce.js";
export type { PkcePair } from "./pkce.js";

export {
  fetchDiscoveryMetadata,
  normalizeIssuer,
} from "./discovery.js";
export type { FetchFn } from "./discovery.js";

export {
  buildAuthorizationUrl,
  buildLogoutUrl,
  buildPasskeyAddUrl,
} from "./urls.js";
export type {
  AuthorizationUrlOptions,
  PasskeyAddUrlOptions,
  UrlBuilderClient,
} from "./urls.js";
