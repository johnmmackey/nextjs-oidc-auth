# @johnmmackey/nextjs-oidc-auth

Cognito OIDC authentication for Next.js App Router: a plug-and-play route
handler factory covering the full sign-in / sign-out / session lifecycle
using authorization code + PKCE + nonce.

**New in 0.7.0:** the adapter is rebuilt on
[`@johnmmackey/oidc-core`](../oidc-core), which owns all OIDC protocol work
(discovery, PKCE, token exchange/refresh, JWKS verification, URL building).
Every endpoint comes from the provider's discovery document. In
particular:

- **Sign-out no longer needs any domain configuration.** The logout URL is
  built from the discovered `end_session_endpoint`, so it follows the
  pool's actual domain (custom or prefix) automatically.
- The `cognitoDomain` config option (and the `COGNITO_DOMAIN` env var
  behind it) is **deprecated and ignored** — it is still accepted so
  existing configs keep working, but it has no effect and can be deleted.

The public API is unchanged from 0.6.x: same exports, same
`CognitoAuthConfig` fields, same handlers, cookies, and session semantics.

Full documentation lives in the [repository root README](../../README.md).
