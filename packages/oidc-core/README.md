# @johnmmackey/oidc-core

Framework-agnostic OIDC client core for Cognito-backed apps. It contains
all of the protocol logic — discovery, authorization URLs, PKCE, token
exchange and refresh, ID-token verification, and logout — with no
framework, session, cookie, or storage opinions. Adapters
(`@johnmmackey/nextjs-oidc-auth`, `@johnmmackey/spa-oidc-auth`) build on
it and own everything app-shaped.

## The one principle: endpoints come from discovery, never from config

Every endpoint — authorize, token, JWKS, and the logout endpoint — is read
from the provider's discovery document
(`${issuer}/.well-known/openid-configuration`), fetched once and cached
per client instance.

There is **no domain configuration anywhere in this package**. In
particular there is no equivalent of the old `COGNITO_DOMAIN` setting:
the logout URL is built from the discovered `end_session_endpoint`, so it
always points at the provider's actual domain (custom domain or prefix
domain) and follows domain changes with zero configuration edits. This
eliminates a whole class of errors — a scheme accidentally included in a
configured domain value used to produce `https://https://…` logout URLs
and silently break sign-out while sign-in kept working.

## Usage

```ts
import {
  createOidcClient,
  generatePkce,
  generateState,
} from "@johnmmackey/oidc-core";

const client = createOidcClient({
  issuer: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_XXXXXXX",
  clientId: "…",
  clientSecret: "…", // omit for public clients (SPAs) — PKCE only
  redirectUri: "https://app.example.com/api/auth/callback",
  // scopes: ["openid", "email", "profile"], // default
  // fetch: customFetch,                    // optional, injectable for tests
});

// Sign-in: redirect the user agent to this URL, keeping the verifier and
// state server-side (or in the SPA's flow state) until the callback.
const { verifier, challenge } = await generatePkce();
const state = generateState();
const authorizeUrl = await client.buildAuthorizationUrl({
  state,
  codeChallenge: challenge,
});

// Callback: exchange the returned code.
const tokens = await client.exchangeCode({ code, codeVerifier: verifier });
const claims = await client.verifyIdToken(tokens.idToken!);

// Later: refresh. If the provider rotates refresh tokens, `refreshToken`
// in the result is the new one — always persist the newest value returned.
const refreshed = await client.refreshTokens({
  refreshToken: tokens.refreshToken!,
});

// Sign-out: send the user agent here to end the provider session.
const logoutUrl = await client.buildLogoutUrl({
  logoutUri: "https://app.example.com/auth/signin",
});
```

## API

### `createOidcClient(config)`

Config: `{ issuer, clientId, clientSecret?, redirectUri, scopes?, fetch? }`.
`clientSecret` is optional: confidential clients send it as HTTP Basic
(`client_secret_basic`, the method Cognito advertises first and the one
the previous package negotiated); public clients omit it and rely on PKCE.

Returns a client with:

| Method | Description |
| --- | --- |
| `getDiscovery()` | The cached discovery metadata for the issuer. |
| `buildAuthorizationUrl({ state, codeChallenge, nonce?, scope?, extraParams? })` | Authorization-code + PKCE (S256) URL from the discovered `authorization_endpoint`. |
| `exchangeCode({ code, codeVerifier })` | POST the code to the discovered `token_endpoint`; returns a `TokenSet`. |
| `refreshTokens({ refreshToken })` | Refresh-token grant; surfaces the rotated refresh token when the provider returns one. |
| `verifyIdToken(idToken, { nonce? })` | Verify signature via the discovered `jwks_uri` (using `jose`) plus issuer, audience, expiry, and optional nonce. Returns the claims. |
| `buildLogoutUrl({ logoutUri })` | Logout URL from the discovered `end_session_endpoint` + `client_id` + `logout_uri`. |
| `buildPasskeyAddUrl({ state, codeChallenge, scope? })` | Cognito helper: the managed-login `/passkeys/add` trip URL on the discovered domain's origin, as a fresh code + PKCE flow. |

### Standalone helpers

- `generatePkce()` → `{ verifier, challenge }`; `calculatePkceChallenge(verifier)`; `generateState()`; `generateNonce()`.
- `fetchDiscoveryMetadata(issuer, fetchFn)` and the pure URL builders
  (`buildAuthorizationUrl`, `buildLogoutUrl`, `buildPasskeyAddUrl` over a
  metadata object) for adapters that manage discovery themselves.
- `OidcError` — thrown for protocol failures; provider `error` /
  `error_description` responses and HTTP status are preserved on the
  instance as `.error`, `.errorDescription`, and `.status`.

### Types

`OidcClientConfig`, `OidcDiscoveryMetadata`, `TokenSet`, `IdTokenClaims`,
and per-method option types are exported.

## Runtime requirements

`fetch` and WebCrypto (`crypto.getRandomValues`, `crypto.subtle`) only —
no Node-specific or DOM-specific APIs, so the same build runs in Node,
browsers, and edge runtimes. The single dependency is
[`jose`](https://www.npmjs.com/package/jose) for JWKS verification.
