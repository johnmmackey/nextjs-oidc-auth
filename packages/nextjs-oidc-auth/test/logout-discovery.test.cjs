const test = require("node:test");
const assert = require("node:assert/strict");
const Module = require("node:module");

const originalLoad = Module._load;

// Fixture discovery document: the provider publishes a CUSTOM domain in its
// endpoints, including end_session_endpoint. The adapter must take the
// logout target from here — never from configuration.
const ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_abc123";
const DISCOVERY_DOCUMENT = {
  issuer: ISSUER,
  authorization_endpoint: "https://auth.custom.example.com/oauth2/authorize",
  token_endpoint: "https://auth.custom.example.com/oauth2/token",
  userinfo_endpoint: "https://auth.custom.example.com/oauth2/userInfo",
  jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  end_session_endpoint: "https://auth.custom.example.com/logout",
};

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
          },
        };
        return response;
      },
    },
  };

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

function createSessionStore() {
  const entries = new Map([
    [
      "session-id-123",
      {
        sub: "user-123",
        accessToken: "access-token",
        accessTokenExpiresAt: Date.now() + 60 * 60 * 1000,
      },
    ],
  ]);

  return {
    entries,
    sessionStore: {
      async get(key) {
        return entries.get(key) ?? null;
      },
      async set(key, value) {
        entries.set(key, value);
      },
      async delete(key) {
        entries.delete(key);
      },
    },
  };
}

async function signOut(overrides = {}) {
  const requestedUrls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    requestedUrls.push(String(url));
    if (String(url) === `${ISSUER}/.well-known/openid-configuration`) {
      return new Response(JSON.stringify(DISCOVERY_DOCUMENT), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  };

  try {
    const { createCognitoAuth } = loadAuthModule();
    const { entries, sessionStore } = createSessionStore();
    const auth = createCognitoAuth({
      region: "us-east-1",
      userPoolId: "us-east-1_abc123",
      clientId: "client-id",
      clientSecret: "client-secret",
      appUrl: "https://competition.example.com",
      sessionStore,
      ...overrides,
    });

    const response = await auth.GET(
      new Request("https://competition.example.com/api/auth/signout", {
        headers: { cookie: "fd_session=session-id-123" },
      }),
      { params: Promise.resolve({ path: ["signout"] }) }
    );

    return { response, entries, requestedUrls };
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function assertDiscoveredLogout(response, entries, requestedUrls) {
  assert.equal(response.status, 302);

  const location = new URL(response.headers.get("Location"));
  assert.equal(location.origin, "https://auth.custom.example.com");
  assert.equal(location.pathname, "/logout");
  assert.equal(location.searchParams.get("client_id"), "client-id");
  assert.equal(
    location.searchParams.get("logout_uri"),
    "https://competition.example.com/auth/signin"
  );

  // The local session is gone and its cookie is cleared.
  assert.equal(entries.has("session-id-123"), false);
  assert.match(response.headers.get("Set-Cookie"), /fd_session=;/);
  assert.match(response.headers.get("Set-Cookie"), /Max-Age=0/);

  // The target came from a real discovery fetch.
  assert.deepEqual(requestedUrls, [
    `${ISSUER}/.well-known/openid-configuration`,
  ]);
}

test("sign-out targets the discovered end_session_endpoint with no cognitoDomain configured", async () => {
  const { response, entries, requestedUrls } = await signOut();
  assertDiscoveredLogout(response, entries, requestedUrls);
});

test("sign-out ignores a stale cognitoDomain and still targets the discovered end_session_endpoint", async () => {
  const { response, entries, requestedUrls } = await signOut({
    cognitoDomain: "stale-wrong.example.com",
  });

  const location = new URL(response.headers.get("Location"));
  assert.notEqual(location.hostname, "stale-wrong.example.com");
  assertDiscoveredLogout(response, entries, requestedUrls);
});
