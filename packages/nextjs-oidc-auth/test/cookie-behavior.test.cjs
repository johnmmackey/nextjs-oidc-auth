const test = require("node:test");
const assert = require("node:assert/strict");
const Module = require("node:module");
const { generateKeyPairSync, createSign } = require("node:crypto");

const originalLoad = Module._load;

// ─── Provider stub ────────────────────────────────────────────────────────────
//
// Up to 0.6.x this file stubbed the protocol by mocking the `openid-client`
// module. Since 0.7.0 the adapter delegates protocol work to
// @johnmmackey/oidc-core, whose only transport seam is `fetch` — so the
// stub now plays the provider at the HTTP level instead: it serves a
// discovery document, a token endpoint returning a REAL RS256-signed ID
// token, and the JWKS document that verifies it. The flow under test
// (discovery → code exchange → ID-token verification → session → cookie)
// therefore runs end to end; only the network is fake. All test cases and
// assertions below are unchanged from the openid-client version.

const ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_abc123";

const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
const PUBLIC_JWK = {
  ...publicKey.export({ format: "jwk" }),
  kid: "test-key-1",
  use: "sig",
  alg: "RS256",
};

function base64urlJson(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function signIdToken() {
  const now = Math.floor(Date.now() / 1000);
  const signingInput = `${base64urlJson({ alg: "RS256", kid: "test-key-1", typ: "JWT" })}.${base64urlJson({
    sub: "user-123",
    email: "user@example.com",
    given_name: "Test",
    family_name: "User",
    iss: ISSUER,
    aud: "client-id",
    iat: now,
    exp: now + 3600,
    auth_time: now,
    nonce: "nonce",
    token_use: "id",
  })}`;
  const signature = createSign("RSA-SHA256").update(signingInput).sign(privateKey);
  return `${signingInput}.${signature.toString("base64url")}`;
}

const DISCOVERY_DOCUMENT = {
  issuer: ISSUER,
  authorization_endpoint: "https://auth.custom.example.com/oauth2/authorize",
  token_endpoint: "https://auth.custom.example.com/oauth2/token",
  userinfo_endpoint: "https://auth.custom.example.com/oauth2/userInfo",
  jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  end_session_endpoint: "https://auth.custom.example.com/logout",
};

let previousFetch = null;

function installProviderStub() {
  if (previousFetch === null) previousFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    if (target === `${ISSUER}/.well-known/openid-configuration`) {
      return new Response(JSON.stringify(DISCOVERY_DOCUMENT), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (target === `${ISSUER}/.well-known/jwks.json`) {
      return new Response(JSON.stringify({ keys: [PUBLIC_JWK] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (target === "https://auth.custom.example.com/oauth2/token") {
      const body = typeof init.body === "string" ? init.body : "";
      if (body.includes("grant_type=refresh_token")) {
        // Mirrors the old openid-client mock's guard.
        throw new Error("refresh should not be called in cookie tests");
      }
      return new Response(
        JSON.stringify({
          access_token: "access-token",
          refresh_token: "refresh-token",
          expires_in: 3600,
          id_token: signIdToken(),
          token_type: "Bearer",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response("not found", { status: 404 });
  };
}

function restoreProviderStub() {
  if (previousFetch !== null) {
    globalThis.fetch = previousFetch;
    previousFetch = null;
  }
}

function serializeCookie(cookie) {
  const parts = [`${cookie.name}=${cookie.value}`];
  if (cookie.httpOnly) parts.push("HttpOnly");
  if (cookie.sameSite) parts.push(`SameSite=${cookie.sameSite}`);
  if (cookie.path) parts.push(`Path=${cookie.path}`);
  if (typeof cookie.maxAge === "number") parts.push(`Max-Age=${cookie.maxAge}`);
  if (cookie.domain) parts.push(`Domain=${cookie.domain}`);
  if (cookie.secure) parts.push("Secure");
  return parts.join("; ");
}

function loadAuthModule() {
  const nextServerMock = {
    NextResponse: {
      redirect(url, init = {}) {
        const headers = new Headers(init.headers);
        headers.set("Location", String(url));
        const response = new Response(null, { status: init.status ?? 307, headers });
        response.cookies = {
          set(cookie) {
            response.cookie = cookie;
            headers.append("Set-Cookie", serializeCookie(cookie));
          },
        };
        return response;
      },
    },
  };

  installProviderStub();

  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === "next/server") return nextServerMock;
    if (request === "server-only") return {};
    return originalLoad.call(this, request, parent, isMain);
  };

  const modulePath = require.resolve("../dist/index.js");
  delete require.cache[modulePath];

  try {
    return require("../dist/index.js");
  } finally {
    Module._load = originalLoad;
  }
}

function createStores() {
  const sessionEntries = new Map();
  const pkceEntries = new Map([
    ["pkce:test-state", { codeVerifier: "verifier", nonce: "nonce" }],
  ]);

  return {
    sessionStore: {
      async get(key) {
        return sessionEntries.get(key) ?? null;
      },
      async set(key, value) {
        sessionEntries.set(key, value);
      },
      async delete(key) {
        sessionEntries.delete(key);
      },
    },
    pkceStore: {
      async get(key) {
        return pkceEntries.get(key) ?? null;
      },
      async set(key, value) {
        pkceEntries.set(key, value);
      },
      async delete(key) {
        pkceEntries.delete(key);
      },
    },
  };
}

async function completeSignIn(overrides = {}) {
  const previousNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";

  const { createCognitoAuth } = loadAuthModule();
  const { sessionStore, pkceStore } = createStores();
  const auth = createCognitoAuth({
    region: "us-east-1",
    userPoolId: "us-east-1_abc123",
    clientId: "client-id",
    clientSecret: "client-secret",
    appUrl: "https://competition.example.com",
    sessionStore,
    pkceStore,
    ...overrides,
  });

  try {
    return await auth.GET(
      new Request("https://competition.example.com/api/auth/callback?state=test-state&code=auth-code"),
      { params: Promise.resolve({ path: ["callback"] }) }
    );
  } finally {
    restoreProviderStub();
    if (previousNodeEnv === undefined) {
      delete process.env.NODE_ENV;
    } else {
      process.env.NODE_ENV = previousNodeEnv;
    }
  }
}

test("default sign-in cookie remains host-only with existing defaults", async () => {
  const response = await completeSignIn();

  assert.equal(response.cookie.name, "fd_session");
  assert.equal(response.cookie.path, "/");
  assert.equal(response.cookie.sameSite, "lax");
  assert.equal(response.cookie.secure, false);
  assert.equal(response.cookie.domain, undefined);
});

test("configured cookie domain is included in the sign-in cookie", async () => {
  const response = await completeSignIn({
    cookieDomain: ".example.com",
    cookiePath: "/",
    cookieSameSite: "none",
    cookieSecure: true,
  });

  assert.equal(response.cookie.domain, ".example.com");
  assert.equal(response.cookie.path, "/");
  assert.equal(response.cookie.sameSite, "none");
  assert.equal(response.cookie.secure, true);
});

test("configured cookie domain is included when clearing the session cookie", async () => {
  const { createCognitoAuth } = loadAuthModule();
  const { sessionStore } = createStores();
  const auth = createCognitoAuth({
    region: "us-east-1",
    userPoolId: "us-east-1_abc123",
    clientId: "client-id",
    clientSecret: "client-secret",
    appUrl: "https://competition.example.com",
    sessionStore,
    cookieName: "shared_session",
    cookieDomain: ".example.com",
    cookiePath: "/",
    cookieSameSite: "none",
    cookieSecure: true,
  });

  const header = await auth.deleteSession(
    new Headers({ cookie: "shared_session=session-id-123" })
  );

  assert.match(header, /shared_session=;/);
  assert.match(header, /Path=\//);
  assert.match(header, /SameSite=None/);
  assert.match(header, /Domain=\.example\.com/);
  assert.match(header, /Secure/);
  assert.match(header, /Max-Age=0/);
});