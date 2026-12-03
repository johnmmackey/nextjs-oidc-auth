import "server-only";
import { randomUUID } from "node:crypto";
import {
  createOidcClient,
  generateNonce,
  generatePkce,
  generateState,
  type OidcClient,
} from "@johnmmackey/oidc-core";
import { NextResponse } from "next/server";

// ─── Public interfaces ────────────────────────────────────────────────────────

/** Generic TTL-bounded key-value store. A single implementation (e.g. Redis)
 *  can satisfy both SessionStore and the internal PKCE store. */
export interface KVStore<T> {
  get(key: string): Promise<T | null>;
  set(key: string, value: T, ttlSeconds: number): Promise<void>;
  delete(key: string): Promise<void>;
}

/** Data stored server-side per session. Never sent to the client. */
export interface SessionData {
  sub: string;
  email?: string;
  givenName?: string;
  familyName?: string;
  accessToken: string;
  refreshToken?: string;
  /** Unix timestamp in milliseconds when the access token expires. */
  accessTokenExpiresAt: number;
  idToken?: string;
}

export type CookieSameSite = "lax" | "strict" | "none";

/** Configuration required to initialise a Cognito OIDC auth handler. */
export interface CognitoAuthConfig {
  region: string;
  userPoolId: string;
  clientId: string;
  clientSecret: string;
  appUrl: string;
  sessionStore: KVStore<SessionData>;
  /**
   * Optional separate store for PKCE state. Defaults to an in-memory
   * globalThis-backed store. Supply the same store as `sessionStore` (or a
   * shared Redis client) to make PKCE state durable across instances.
   */
  pkceStore?: KVStore<PkceEntry>;
  /** Cookie name. Defaults to "fd_session". */
  cookieName?: string;
  /** Optional cookie domain. Defaults to a host-only cookie. */
  cookieDomain?: string;
  /** Cookie path. Defaults to "/". */
  cookiePath?: string;
  /** SameSite policy. Defaults to "lax". */
  cookieSameSite?: CookieSameSite;
  /** Secure flag. Defaults to true in production, otherwise false. */
  cookieSecure?: boolean;
  /** Session TTL in seconds. Defaults to 8 hours. */
  sessionTtlSeconds?: number;
  /** PKCE state TTL in seconds. Defaults to 10 minutes. */
  pkceTtlSeconds?: number;
  /**
   * Path to redirect to after a sign-in or callback error.
   * Defaults to "/auth/signin".
   */
  authErrorRedirectPath?: string;
  /**
   * Path to redirect to after a successful sign-in. Defaults to "/".
   */
  signInRedirectPath?: string;
  /**
   * @deprecated Since 0.7.0 this option is accepted for backward
   * compatibility but IGNORED. Sign-out now always redirects to the
   * provider's logout endpoint as published in its OIDC discovery
   * document (`end_session_endpoint`), so the Cognito SSO session is
   * terminated without any domain configuration. Remove it from your
   * config; behaviour will not change.
   */
  cognitoDomain?: string;
  /**
   * URI to redirect to after Cognito logout. Must be registered in the
   * Cognito app client's allowed sign-out URLs.
   * Defaults to "${appUrl}/auth/signin".
   */
  logoutUri?: string;
  /**
   * OAuth scopes to request during sign-in.
   * Defaults to "openid email profile" which includes given_name and family_name claims.
   */
  scope?: string;
  /**
   * Enable debug logging to stdout. Each step of the sign-in/sign-out flow
   * emits a `[oidc-auth]` prefixed log line so you can pinpoint exactly where
   * a hang or error occurs.
   *
   * Can also be enabled at runtime by setting the `OIDC_DEBUG=1` environment
   * variable without changing code.
   *
   * Defaults to `false`.
   */
  debug?: boolean;
  /**
   * Optional callback invoked once per login, immediately after the session is
   * first written to the session store. Use this to provision user records,
   * sync profile data, or trigger post-login side effects.
   *
   * Any error thrown here is propagated and will prevent the sign-in redirect
   * from completing, so catch internally if you want sign-in to succeed
   * regardless.
   */
  onSignIn?: (session: SessionData) => Promise<void> | void;
}

export interface SessionCookie {
  name: string;
  value: string;
  httpOnly: true;
  sameSite: CookieSameSite;
  path: string;
  maxAge: number;
  secure: boolean;
  domain?: string;
}

interface CookieScope {
  domain?: string;
  path: string;
  sameSite: CookieSameSite;
  secure: boolean;
}

type AuthFlowStage = "signin" | "callback";

type AuthErrorCode = "auth_failed" | "login_timeout";

// ─── Internal types ───────────────────────────────────────────────────────────

export interface PkceEntry {
  codeVerifier: string;
  nonce: string;
}

// ─── globalThis declarations ──────────────────────────────────────────────────

declare global {
  // eslint-disable-next-line no-var
  var __cgOidcKV: Map<string, MemEntry<unknown>> | undefined;
}

// ─── Default in-memory KV store (globalThis-backed for Next.js HMR safety) ───

type MemEntry<T> = { value: T; expiresAt: number };

function getGlobalMap(): Map<string, MemEntry<unknown>> {
  if (!globalThis.__cgOidcKV) {
    globalThis.__cgOidcKV = new Map();
  }
  return globalThis.__cgOidcKV;
}

function makeMemoryKVStore<T>(): KVStore<T> {
  const map = getGlobalMap();
  return {
    async get(key) {
      const entry = map.get(key) as MemEntry<T> | undefined;
      if (!entry) return null;
      if (Date.now() > entry.expiresAt) {
        map.delete(key);
        return null;
      }
      return entry.value;
    },
    async set(key, value, ttlSeconds) {
      map.set(key, { value, expiresAt: Date.now() + ttlSeconds * 1000 });
    },
    async delete(key) {
      map.delete(key);
    },
  };
}

// ─── Factory ──────────────────────────────────────────────────────────────────

export function createCognitoAuth(config: CognitoAuthConfig) {
  const {
    region,
    userPoolId,
    clientId,
    clientSecret,
    appUrl,
    sessionStore,
    cookieName = "fd_session",
    cookieDomain,
    cookiePath = "/",
    cookieSameSite = "lax",
    cookieSecure = process.env.NODE_ENV === "production",
    sessionTtlSeconds = 8 * 60 * 60,
    pkceTtlSeconds = 10 * 60,
    authErrorRedirectPath = "/auth/signin",
    signInRedirectPath = "/",
    // Accepted for backward compatibility; deliberately unused since 0.7.0.
    // Logout is built from the discovered end_session_endpoint instead.
    cognitoDomain: _cognitoDomain,
    logoutUri,
    scope = "openid email profile",
  } = config;

  const debugEnabled = config.debug ?? process.env.OIDC_DEBUG === "1";
  const log = debugEnabled
    ? (msg: string, ...args: unknown[]) => console.log(`[oidc-auth] ${msg}`, ...args)
    : () => {};

  const pkceStore: KVStore<PkceEntry> = config.pkceStore ?? makeMemoryKVStore<PkceEntry>();

  const cookieScope: CookieScope = {
    domain: cookieDomain,
    path: cookiePath,
    sameSite: cookieSameSite,
    secure: cookieSecure,
  };

  const redirectUri = `${appUrl}/api/auth/callback`;

  const issuer = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;

  // Lazily-created OIDC client (from @johnmmackey/oidc-core) for this auth
  // instance. The core client fetches the provider's discovery document once
  // and caches it per instance; every endpoint (authorize, token, JWKS,
  // logout) is taken from that document.
  //
  // Up to 0.6.x this package cached openid-client's Configuration at module
  // level, because HMR re-evaluation produced a new Configuration class and
  // stale instances failed its instanceof checks. The core client holds only
  // plain data and closures, so a per-instance client is safe — and more
  // correct: two auth instances for different pools can now coexist in one
  // process without sharing a cached configuration.
  let _client: OidcClient | null = null;
  function getClient(): OidcClient {
    if (!_client) {
      log("discovery: creating OIDC client for issuer %s", issuer);
      _client = createOidcClient({
        issuer,
        clientId,
        clientSecret,
        redirectUri,
        scopes: scope,
      });
      log("discovery: client ready (discovery document fetched lazily)");
    }
    return _client;
  }

  // ─── Core auth functions ────────────────────────────────────────────────

  async function beginSignIn(): Promise<URL> {
    log("beginSignIn: start");
    const client = getClient();
    const state = generateState();
    const nonce = generateNonce();
    const { verifier: codeVerifier, challenge: codeChallenge } = await generatePkce();

    log("beginSignIn: storing PKCE state=%s", state);
    await pkceStore.set(`pkce:${state}`, { codeVerifier, nonce }, pkceTtlSeconds);
    log("beginSignIn: PKCE stored");

    const authUrl = await client.buildAuthorizationUrl({
      state,
      codeChallenge,
      nonce,
    });
    log("beginSignIn: redirecting to %s", authUrl.toString());
    return authUrl;
  }

  async function completeSignIn(callbackUrl: URL): Promise<{ cookie: SessionCookie }> {
    const state = callbackUrl.searchParams.get("state") ?? "";
    log("completeSignIn: start, state=%s", state);

    log("completeSignIn: looking up PKCE state");
    const pending = await pkceStore.get(`pkce:${state}`);
    log("completeSignIn: PKCE lookup done, found=%s", !!pending);
    if (!pending) throw new Error("Invalid or expired OAuth state");
    await pkceStore.delete(`pkce:${state}`);

    // A provider error response (e.g. the user cancelled at the hosted UI)
    // arrives on the callback URL instead of a code. Surface it as a failed
    // sign-in, matching the error the 0.6.x token-exchange call produced.
    const errorParam = callbackUrl.searchParams.get("error");
    if (errorParam) {
      const errorDescription = callbackUrl.searchParams.get("error_description");
      throw new Error(
        `Authorization failed: ${errorParam}${errorDescription ? ` (${errorDescription})` : ""}`
      );
    }
    const code = callbackUrl.searchParams.get("code");
    if (!code) throw new Error("Missing authorization code in callback URL");

    // The token exchange sends the redirect_uri from the client config,
    // which is `${appUrl}/api/auth/callback` by construction — the same
    // value 0.6.x derived by reconstructing the callback URL against the
    // app origin, without depending on the request's internal hostname.
    const client = getClient();
    log("completeSignIn: starting token exchange");
    const tokens = await client.exchangeCode({
      code,
      codeVerifier: pending.codeVerifier,
    });
    if (!tokens.idToken) throw new Error("No ID token claims in token response");

    log("completeSignIn: verifying ID token");
    const claims = await client.verifyIdToken(tokens.idToken, {
      nonce: pending.nonce,
    });
    log("completeSignIn: token exchange complete, sub=%s", claims.sub);

    const sessionData: SessionData = {
      sub: claims.sub,
      email: typeof claims.email === "string" ? claims.email : undefined,
      givenName: typeof claims.given_name === "string" ? claims.given_name : undefined,
      familyName: typeof claims.family_name === "string" ? claims.family_name : undefined,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      accessTokenExpiresAt: Date.now() + (tokens.expiresIn ?? 3600) * 1000,
      idToken: tokens.idToken,
    };

    const sessionId = randomUUID();
    log("completeSignIn: storing session id=%s", sessionId);
    await sessionStore.set(sessionId, sessionData, sessionTtlSeconds);
    log("completeSignIn: session stored");

    if (config.onSignIn) {
      log("completeSignIn: calling onSignIn hook");
      await config.onSignIn(sessionData);
      log("completeSignIn: onSignIn hook complete");
    }

    return {
      cookie: {
        name: cookieName,
        value: sessionId,
        httpOnly: true,
        sameSite: cookieScope.sameSite,
        path: cookieScope.path,
        maxAge: sessionTtlSeconds,
        secure: cookieScope.secure,
        domain: cookieScope.domain,
      },
    };
  }

  async function getSession(headers: Headers): Promise<SessionData | null> {
    const sessionId = parseCookieHeader(headers.get("cookie") ?? "", cookieName);
    if (!sessionId) return null;

    const data = await sessionStore.get(sessionId);
    if (!data) return null;

    // Auto-refresh when within 5 minutes of expiry
    if (data.refreshToken && Date.now() > data.accessTokenExpiresAt - 5 * 60 * 1000) {
      log("getSession: access token near expiry, refreshing for sub=%s", data.sub);
      try {
        const client = getClient();
        const tokens = await client.refreshTokens({
          refreshToken: data.refreshToken,
        });
        const refreshed: SessionData = {
          ...data,
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken ?? data.refreshToken,
          accessTokenExpiresAt: Date.now() + (tokens.expiresIn ?? 3600) * 1000,
        };
        await sessionStore.set(sessionId, refreshed, sessionTtlSeconds);
        log("getSession: token refresh complete");
        return refreshed;
      } catch (err) {
        log("getSession: token refresh failed: %s", String(err));
        // Refresh failed — return stale session; will retry on next request
      }
    }

    return data;
  }

  async function deleteSession(headers: Headers): Promise<string> {
    const sessionId = parseCookieHeader(headers.get("cookie") ?? "", cookieName);
    if (sessionId) await sessionStore.delete(sessionId);
    return clearSessionCookie({ name: cookieName, ...cookieScope });
  }

  function classifyAuthError(stage: AuthFlowStage, error: unknown): AuthErrorCode {
    if (stage === "callback" && error instanceof Error && error.message === "Invalid or expired OAuth state") {
      return "login_timeout";
    }

    return "auth_failed";
  }

  function buildAuthErrorRedirect(stage: AuthFlowStage, error: unknown): URL {
    const dest = new URL(authErrorRedirectPath, appUrl);
    dest.searchParams.set("error", classifyAuthError(stage, error));
    return dest;
  }

  // ─── Next.js App Router handlers ───────────────────────────────────────

  type Ctx = { params: Promise<{ path: string[] }> };

  async function GET(request: Request, { params }: Ctx): Promise<Response> {
    const [segment] = (await params).path;
    log("GET /api/auth/%s", segment);

    switch (segment) {
      case "signin": {
        try {
          return NextResponse.redirect(await beginSignIn());
        } catch (err) {
          console.error("[oidc-auth] signin error:", err);
          return NextResponse.redirect(buildAuthErrorRedirect("signin", err));
        }
      }
      case "callback": {
        try {
          const { cookie } = await completeSignIn(new URL(request.url));
          const dest = new URL(signInRedirectPath, appUrl);
          log("completeSignIn: redirecting to %s", dest.toString());
          const res = NextResponse.redirect(dest);
          res.cookies.set(cookie);
          return res;
        } catch (err) {
          console.error("[oidc-auth] callback error:", err);
          return NextResponse.redirect(buildAuthErrorRedirect("callback", err));
        }
      }
      case "session": {
        const session = await getSession(request.headers);
        if (!session) return Response.json({ error: "Unauthorized" }, { status: 401 });
        const { sub, email, givenName, familyName } = session;
        return Response.json({ sub, email, givenName, familyName });
      }
      case "signout": {
        log("signout: clearing session");
        const clearCookie = await deleteSession(request.headers);
        const postLogoutRedirect = logoutUri ?? `${appUrl}/auth/signin`;
        // Since 0.7.0 sign-out always terminates the provider session too:
        // the logout URL is built from the discovered end_session_endpoint,
        // with no domain configuration (the deprecated cognitoDomain option
        // is ignored). If discovery is unavailable the local session is
        // already cleared, so fall back to the plain post-logout redirect —
        // the destination 0.6.x used when no cognitoDomain was configured.
        let dest: string;
        try {
          dest = (
            await getClient().buildLogoutUrl({ logoutUri: postLogoutRedirect })
          ).toString();
        } catch (err) {
          log("signout: could not build logout URL, falling back: %s", String(err));
          console.error(
            "[oidc-auth] signout: could not build provider logout URL; provider session may remain active:",
            err,
          );
          dest = postLogoutRedirect;
        }
        log("signout: redirecting to %s", dest);
        return NextResponse.redirect(dest, {
          status: 302,
          headers: { "Set-Cookie": clearCookie },
        });
      }
      default:
        return new Response("Not Found", { status: 404 });
    }
  }

  async function POST(request: Request, { params }: Ctx): Promise<Response> {
    const [segment] = (await params).path;
    if (segment !== "signout") return new Response("Not Found", { status: 404 });
    const cookieHeader = await deleteSession(request.headers);
    return new Response(null, { status: 204, headers: { "Set-Cookie": cookieHeader } });
  }

  return { GET, POST, getSession, deleteSession };
}

// ─── Cookie helpers ───────────────────────────────────────────────────────────

function clearSessionCookie(cookie: Pick<SessionCookie, "name" | "domain" | "path" | "sameSite" | "secure">): string {
  const domain = cookie.domain ? `; Domain=${cookie.domain}` : "";
  const secure = cookie.secure ? "; Secure" : "";
  return `${cookie.name}=; HttpOnly; SameSite=${formatSameSite(cookie.sameSite)}; Path=${cookie.path}; Max-Age=0${domain}${secure}`;
}

function formatSameSite(value: CookieSameSite): "Lax" | "Strict" | "None" {
  switch (value) {
    case "strict":
      return "Strict";
    case "none":
      return "None";
    default:
      return "Lax";
  }
}

function parseCookieHeader(cookieHeader: string, name: string): string | null {
  const match = cookieHeader.match(new RegExp(`(?:^|;)\\s*${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}
