# @johnmmackey/nextjs-oidc-auth

Cognito OIDC authentication for Next.js App Router. Provides a plug-and-play route handler factory covering the full sign-in / sign-out / session lifecycle using PKCE + nonce via [`@johnmmackey/oidc-core`](packages/oidc-core) (since 0.7.0; previously `openid-client`).

## Features

- PKCE + nonce sign-in via the Cognito hosted UI
- Server-side sessions stored in any `KVStore` implementation (Redis, DynamoDB, etc.)
- Automatic access-token refresh when within 5 minutes of expiry
- Configurable auth failure redirects with stable error codes for expired login attempts and general auth failures
- Optional `onSignIn` hook for user provisioning or post-login side effects
- Cognito SSO logout via the discovered `end_session_endpoint` (clears both the app session and the Cognito session) — no domain configuration required
- Built-in in-memory store for local development (safe across Next.js HMR reloads)
- Debug logging via `debug: true` or `OIDC_DEBUG=1`

## Requirements

- Next.js ≥ 15 (App Router)
- `server-only` package

## Installation

```bash
npm install @johnmmackey/nextjs-oidc-auth
```

## Setup

### 1. Create the catch-all API route

Create `app/api/auth/[...path]/route.ts`:

```ts
import { createCognitoAuth } from "@johnmmackey/nextjs-oidc-auth";

const { GET, POST } = createCognitoAuth({
  region: process.env.AWS_REGION!,
  userPoolId: process.env.COGNITO_USER_POOL_ID!,
  clientId: process.env.COGNITO_CLIENT_ID!,
  clientSecret: process.env.COGNITO_CLIENT_SECRET!,
  appUrl: process.env.APP_URL!,            // e.g. "https://myapp.example.com"
  sessionStore: myRedisSessionStore,       // see KVStore section below
});

export { GET, POST };
```

This single route handles all of the following paths automatically:

| Path | Description |
|---|---|
| `GET /api/auth/signin` | Starts the OIDC flow — redirects to Cognito |
| `GET /api/auth/callback` | Handles the authorization code callback, sets the session cookie, then redirects to `signInRedirectPath` |
| `GET /api/auth/session` | Returns `{ sub, email, givenName, familyName }` for the current session (401 if unauthenticated) |
| `GET /api/auth/signout` | Clears the session cookie and redirects to Cognito's discovered logout endpoint |
| `POST /api/auth/signout` | Clears the session cookie (204 No Content) — useful for client-side sign-out |

Auth failures during `signin` or `callback` redirect to `authErrorRedirectPath` with one of these query params:

| Query value | Meaning |
|---|---|
| `error=login_timeout` | The OAuth `state` was missing or expired before the callback completed |
| `error=auth_failed` | Any other sign-in or callback failure |

### 2. Register the callback URL in Cognito

Add `https://<your-app-url>/api/auth/callback` to the **Allowed callback URLs** in your Cognito app client.

### 3. Protect server components / route handlers

Use `getSession` in any Server Component or Route Handler:

```ts
import { createCognitoAuth } from "@johnmmackey/nextjs-oidc-auth";
import { headers } from "next/headers";
import { redirect } from "next/navigation";

const { getSession } = createCognitoAuth({ /* same config */ });

export default async function ProtectedPage() {
  const session = await getSession(await headers());
  if (!session) redirect("/api/auth/signin");

  return <div>Hello, {session.givenName}!</div>;
}
```

If you want a branded sign-in page at `/auth/signin`, have that page link or redirect to `/api/auth/signin`. The library only creates the `/api/auth/*` endpoints.

`getSession` returns a `SessionData` object or `null`:

```ts
interface SessionData {
  sub: string;
  email?: string;
  givenName?: string;
  familyName?: string;
  accessToken: string;
  refreshToken?: string;
  accessTokenExpiresAt: number; // Unix ms
  idToken?: string;
}
```

## Configuration

| Option | Type | Default | Description |
|---|---|---|---|
| `region` | `string` | **required** | AWS region of the Cognito User Pool |
| `userPoolId` | `string` | **required** | Cognito User Pool ID |
| `clientId` | `string` | **required** | Cognito app client ID |
| `clientSecret` | `string` | **required** | Cognito app client secret |
| `appUrl` | `string` | **required** | Public base URL of the app (no trailing slash) |
| `sessionStore` | `KVStore<SessionData>` | **required** | Server-side session storage |
| `pkceStore` | `KVStore<PkceEntry>` | in-memory | Storage for PKCE state during the auth flow |
| `cookieName` | `string` | `"fd_session"` | Name of the session cookie |
| `cookieDomain` | `string` | host-only | Cookie domain scope. Set to a parent domain such as `".example.com"` to share a session across subdomains |
| `cookiePath` | `string` | `"/"` | Cookie path scope |
| `cookieSameSite` | `"lax" \| "strict" \| "none"` | `"lax"` | SameSite attribute for the session cookie |
| `cookieSecure` | `boolean` | `NODE_ENV === "production"` | Secure attribute for the session cookie |
| `sessionTtlSeconds` | `number` | `28800` (8 h) | Session lifetime in seconds |
| `pkceTtlSeconds` | `number` | `600` (10 min) | PKCE state lifetime in seconds |
| `authErrorRedirectPath` | `string` | `"/auth/signin"` | App route to redirect to when sign-in or callback fails. Receives `?error=auth_failed` or `?error=login_timeout` |
| `signInRedirectPath` | `string` | `"/"` | Where to redirect after successful sign-in |
| `cognitoDomain` | `string` | — | **Deprecated — ignored since 0.7.0.** Sign-out is built from the discovery document's `end_session_endpoint`; this option is accepted for backward compatibility only and can be removed |
| `logoutUri` | `string` | `${appUrl}/auth/signin` | Post-logout redirect URI (must be registered in Cognito) |
| `scope` | `string` | `"openid email profile"` | OAuth scopes requested during sign-in |
| `debug` | `boolean` | `false` | Enable `[oidc-auth]` checkpoint logging to stdout |
| `onSignIn` | `(session: SessionData) => Promise<void> \| void` | — | Runs once after the session is written, before the browser is redirected back to the app |

### Handling auth errors in your app

Because auth failures redirect to an app route rather than returning raw JSON, you can render user-friendly states on your own sign-in page:

```tsx
import Link from "next/link";

export default async function SignInPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const { error } = await searchParams;

  return (
    <main>
      {error === "login_timeout" && (
        <p>Your sign-in attempt expired. Please try again.</p>
      )}
      {error === "auth_failed" && (
        <p>Sign-in failed. Please try again.</p>
      )}

      <Link href="/api/auth/signin">Continue with Cognito</Link>
    </main>
  );
}
```

Set `authErrorRedirectPath` if your sign-in page lives somewhere other than `/auth/signin`.

### Post-login provisioning hook

Use `onSignIn` for one-time work that should happen immediately after a successful login, such as syncing a user record:

```ts
createCognitoAuth({
  // ...
  onSignIn: async (session) => {
    await ensureUserExists({
      subject: session.sub,
      email: session.email,
      givenName: session.givenName,
      familyName: session.familyName,
    });
  },
});
```

If `onSignIn` throws, sign-in is treated as failed and the browser is redirected to `authErrorRedirectPath`.

### Cookie scoping and shared sessions

By default, the library issues a host-only session cookie, so existing behavior is unchanged. That is the right choice for a single app host, including the common case where the same host is used on different local ports.

To share a session cookie across subdomains such as `competition.example.com` and `officials.example.com`, set `cookieDomain` to the parent domain:

```ts
createCognitoAuth({
  // ...
  appUrl: "https://competition.example.com",
  cookieDomain: ".example.com",
  cookieSameSite: "lax",
  cookieSecure: true,
});
```

Notes:

- Leaving `cookieDomain` unset keeps the cookie host-only.
- Apps on the same host but different ports usually do not need `cookieDomain`.
- Cross-subdomain production deployments should use HTTPS. In practice that means leaving `cookieSecure` enabled or setting it explicitly to `true`.

### Migration notes

**0.7.0:** No code changes are required for existing consumers. The
adapter now runs on `@johnmmackey/oidc-core`; the `cognitoDomain` option
(and the `COGNITO_DOMAIN` env var behind it) is deprecated and ignored —
you can delete both. Sign-out now always terminates the Cognito session
via the discovered logout endpoint, including in apps that never set
`cognitoDomain`.

No code changes are required for existing consumers.

- If you omit the new cookie options, behavior stays the same: host-only cookie, `Path=/`, `SameSite=lax`, and `Secure` enabled automatically in production only.
- To share a session across subdomains, set `cookieDomain` to a parent domain such as `".example.com"` in every participating app.
- If you set `cookieSameSite: "none"`, you should also set `cookieSecure: true` for browser compatibility.
- Sign-out now clears cookies using the same scope attributes as sign-in, so shared-domain cookies are deleted correctly when `cookieDomain` is configured.

### Release checklist

Use this flow when cutting a git-tagged release:

1. Confirm the intended version is set in `package.json` and `package-lock.json`.
2. Update `CHANGELOG.md` so the release notes are under a dated heading for that version.
3. Run `npm test`.
4. Run `npm pack --dry-run` and confirm only the expected files will ship.
5. Commit the release changes, for example `git add . && git commit -m "release: v0.5.0"`.
6. Create an annotated tag, for example `git tag -a v0.5.0 -m "v0.5.0"`.
7. Push the commit and tag with `git push origin main --follow-tags`.
8. Publish the package with `npm publish` from the tagged commit.
9. Verify the published version and, if you use GitHub releases, create a release from the matching tag.

## KVStore interface

Any object that satisfies this interface can be used as `sessionStore` or `pkceStore`:

```ts
interface KVStore<T> {
  get(key: string): Promise<T | null>;
  set(key: string, value: T, ttlSeconds: number): Promise<void>;
  delete(key: string): Promise<void>;
}
```

### Example: Redis (ioredis)

```ts
import Redis from "ioredis";

const redis = new Redis(process.env.REDIS_URL!);

const sessionStore = {
  async get(key: string) {
    const value = await redis.get(key);
    return value ? JSON.parse(value) : null;
  },
  async set(key: string, value: unknown, ttlSeconds: number) {
    await redis.set(key, JSON.stringify(value), "EX", ttlSeconds);
  },
  async delete(key: string) {
    await redis.del(key);
  },
};
```

You can pass the same store for both `sessionStore` and `pkceStore` to avoid maintaining two connections.

## Cognito SSO logout

Sign-out always terminates the Cognito SSO session as well as the app
session. Since 0.7.0 the logout URL is built from the provider's OIDC
discovery document (`end_session_endpoint`), so it follows the pool's
actual domain — custom or prefix — with no configuration:

`GET /api/auth/signout` redirects to  
`https://<discovered-domain>/logout?client_id=<clientId>&logout_uri=<logoutUri>`.

Set `logoutUri` if the post-logout destination differs from the default
`${appUrl}/auth/signin` (it must be in the Cognito app client's allowed
sign-out URLs):

```ts
createCognitoAuth({
  // ...
  logoutUri: "https://myapp.example.com/auth/signin",
});
```

The pre-0.7.0 `cognitoDomain` option is deprecated and ignored; leaving it
in your config is harmless, and removing it changes nothing.

## Debug logging

```ts
createCognitoAuth({
  // ...
  debug: true,
});
```

Or set the environment variable at runtime without changing code:

```
OIDC_DEBUG=1
```

Log lines are prefixed with `[oidc-auth]` and trace each async step (OIDC discovery, PKCE storage, token exchange, session write).

## Exported types

```ts
export interface KVStore<T> { ... }
export interface SessionData { ... }
export interface SessionCookie { ... }
export interface PkceEntry { ... }
export interface CognitoAuthConfig { ... }
export function createCognitoAuth(config: CognitoAuthConfig): {
  GET: (request: Request, ctx: Ctx) => Promise<Response>;
  POST: (request: Request, ctx: Ctx) => Promise<Response>;
  getSession: (headers: Headers) => Promise<SessionData | null>;
  deleteSession: (headers: Headers) => Promise<string>;
};
```

## License

MIT
