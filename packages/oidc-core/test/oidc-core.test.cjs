const test = require("node:test");
const assert = require("node:assert/strict");

// The package builds to ESM, so the tests load it with a dynamic import.
let corePromise;
function loadCore() {
  if (!corePromise) corePromise = import("../dist/index.js");
  return corePromise;
}

// Fixture shaped like the real MCDL prod discovery document
// (pool us-east-1_DpPVTfSG1, custom domain auth.mcdiving.org).
const ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_DpPVTfSG1";
const DISCOVERY = {
  issuer: ISSUER,
  authorization_endpoint: "https://auth.mcdiving.org/oauth2/authorize",
  token_endpoint: "https://auth.mcdiving.org/oauth2/token",
  userinfo_endpoint: "https://auth.mcdiving.org/oauth2/userInfo",
  revocation_endpoint: "https://auth.mcdiving.org/oauth2/revoke",
  end_session_endpoint: "https://auth.mcdiving.org/logout",
  jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  code_challenge_methods_supported: ["S256"],
  grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
  response_types_supported: ["code", "token"],
  scopes_supported: ["openid", "email", "phone", "profile"],
  token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
  id_token_signing_alg_values_supported: ["RS256"],
  subject_types_supported: ["public"],
};

const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function defaultTokenResponse() {
  return {
    access_token: "access-token",
    id_token: "id-token",
    refresh_token: "refresh-token-1",
    expires_in: 3600,
    token_type: "Bearer",
  };
}

/**
 * A mock fetch that serves the fixture discovery document and a configurable
 * token endpoint. Records every call for assertions.
 * `tokenResponder` receives the request init and returns a Response.
 */
function makeMockFetch({ tokenResponder, jwks } = {}) {
  const calls = [];
  const fetchMock = async (url, init = {}) => {
    const href = String(url);
    calls.push({ url: href, init });
    if (href === DISCOVERY_URL) return jsonResponse(DISCOVERY);
    if (href === DISCOVERY.token_endpoint) {
      return tokenResponder
        ? tokenResponder(init)
        : jsonResponse(defaultTokenResponse());
    }
    if (href === DISCOVERY.jwks_uri && jwks) return jsonResponse(jwks);
    throw new Error(`Unexpected fetch: ${href}`);
  };
  return { fetchMock, calls };
}

async function makeClient(mock, overrides = {}) {
  const { createOidcClient } = await loadCore();
  return createOidcClient({
    issuer: ISSUER,
    clientId: "test-client",
    redirectUri: "https://app.example.com/api/auth/callback",
    fetch: mock.fetchMock,
    ...overrides,
  });
}

function tokenCall(mock) {
  return mock.calls.find((c) => c.url === DISCOVERY.token_endpoint);
}

test("discovery is fetched once and cached across calls", async () => {
  const mock = makeMockFetch();
  const client = await makeClient(mock);

  await client.getDiscovery();
  await client.buildAuthorizationUrl({ state: "s", codeChallenge: "c" });
  await client.buildLogoutUrl({ logoutUri: "https://app.example.com/" });

  const discoveryCalls = mock.calls.filter((c) => c.url === DISCOVERY_URL);
  assert.equal(discoveryCalls.length, 1);
});

test("a failed discovery fetch is not cached — the next call retries", async () => {
  let discoveryAttempts = 0;
  const fetchMock = async (url) => {
    const href = String(url);
    if (href === DISCOVERY_URL) {
      discoveryAttempts += 1;
      if (discoveryAttempts === 1) {
        throw new Error("transient network failure");
      }
      return jsonResponse(DISCOVERY);
    }
    throw new Error(`Unexpected fetch: ${href}`);
  };
  const { createOidcClient } = await loadCore();
  const client = createOidcClient({
    issuer: ISSUER,
    clientId: "test-client",
    redirectUri: "https://app.example.com/api/auth/callback",
    fetch: fetchMock,
  });

  // The first operation rejects because discovery itself failed...
  await assert.rejects(
    client.buildAuthorizationUrl({ state: "s", codeChallenge: "c" }),
  );

  // ...but the rejection is not cached: the next operation retries the
  // fetch and succeeds.
  const url = await client.buildAuthorizationUrl({
    state: "s",
    codeChallenge: "c",
  });
  assert.equal(url.origin + url.pathname, DISCOVERY.authorization_endpoint);
  assert.equal(discoveryAttempts, 2);

  // The successful result is cached as before: no third fetch.
  await client.getDiscovery();
  assert.equal(discoveryAttempts, 2);
});

test("authorization URL carries all required params including the S256 challenge", async () => {
  const mock = makeMockFetch();
  const client = await makeClient(mock);

  const url = await client.buildAuthorizationUrl({
    state: "state-123",
    codeChallenge: "challenge-abc",
    nonce: "nonce-xyz",
  });

  assert.equal(url.origin + url.pathname, DISCOVERY.authorization_endpoint);
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("client_id"), "test-client");
  assert.equal(
    url.searchParams.get("redirect_uri"),
    "https://app.example.com/api/auth/callback",
  );
  assert.equal(url.searchParams.get("scope"), "openid email profile");
  assert.equal(url.searchParams.get("state"), "state-123");
  assert.equal(url.searchParams.get("nonce"), "nonce-xyz");
  assert.equal(url.searchParams.get("code_challenge"), "challenge-abc");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
});

test("PKCE challenge matches the RFC 7636 test vector", async () => {
  const { calculatePkceChallenge } = await loadCore();
  const challenge = await calculatePkceChallenge(
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
  );
  assert.equal(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

test("generatePkce returns a consistent verifier/challenge pair", async () => {
  const { generatePkce, calculatePkceChallenge } = await loadCore();
  const { verifier, challenge } = await generatePkce();
  assert.match(verifier, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(challenge, await calculatePkceChallenge(verifier));
});

test("logout URL is built from the discovered end_session_endpoint", async () => {
  const mock = makeMockFetch();
  const client = await makeClient(mock);

  const url = await client.buildLogoutUrl({
    logoutUri: "https://app.example.com/auth/signin",
  });

  // The regression test for the COGNITO_DOMAIN removal: the base is the
  // fixture's end_session_endpoint, which no config value supplied.
  assert.equal(url.origin + url.pathname, DISCOVERY.end_session_endpoint);
  assert.equal(url.searchParams.get("client_id"), "test-client");
  assert.equal(
    url.searchParams.get("logout_uri"),
    "https://app.example.com/auth/signin",
  );
});

test("code exchange sends the client secret (Basic) when one is configured", async () => {
  const mock = makeMockFetch();
  const client = await makeClient(mock, { clientSecret: "test-secret" });

  const tokens = await client.exchangeCode({
    code: "auth-code",
    codeVerifier: "verifier-1",
  });

  const call = tokenCall(mock);
  assert.ok(call, "token endpoint was called");
  const expectedBasic = Buffer.from("test-client:test-secret").toString("base64");
  assert.equal(call.init.headers.Authorization, `Basic ${expectedBasic}`);

  const body = new URLSearchParams(call.init.body);
  assert.equal(body.get("grant_type"), "authorization_code");
  assert.equal(body.get("code"), "auth-code");
  assert.equal(body.get("code_verifier"), "verifier-1");
  assert.equal(
    body.get("redirect_uri"),
    "https://app.example.com/api/auth/callback",
  );
  assert.equal(body.get("client_id"), "test-client");
  assert.equal(body.get("client_secret"), null);

  assert.equal(tokens.accessToken, "access-token");
  assert.equal(tokens.idToken, "id-token");
  assert.equal(tokens.refreshToken, "refresh-token-1");
  assert.equal(tokens.expiresIn, 3600);
  assert.equal(tokens.tokenType, "Bearer");
});

test("code exchange omits client authentication for a public client", async () => {
  const mock = makeMockFetch();
  const client = await makeClient(mock); // no clientSecret

  await client.exchangeCode({ code: "auth-code", codeVerifier: "verifier-1" });

  const call = tokenCall(mock);
  assert.ok(call, "token endpoint was called");
  assert.equal(call.init.headers.Authorization, undefined);
  const body = new URLSearchParams(call.init.body);
  assert.equal(body.get("client_secret"), null);
  assert.equal(body.get("code_verifier"), "verifier-1");
});

test("refresh returns the rotated refresh token when the provider supplies one", async () => {
  const mock = makeMockFetch({
    tokenResponder: () =>
      jsonResponse({
        access_token: "access-token-2",
        id_token: "id-token-2",
        refresh_token: "refresh-token-2",
        expires_in: 3600,
        token_type: "Bearer",
      }),
  });
  const client = await makeClient(mock, { clientSecret: "test-secret" });

  const tokens = await client.refreshTokens({ refreshToken: "refresh-token-1" });

  assert.equal(tokens.accessToken, "access-token-2");
  assert.equal(tokens.refreshToken, "refresh-token-2");

  const body = new URLSearchParams(tokenCall(mock).init.body);
  assert.equal(body.get("grant_type"), "refresh_token");
  assert.equal(body.get("refresh_token"), "refresh-token-1");
});

test("refresh leaves refreshToken undefined when the provider does not rotate", async () => {
  const mock = makeMockFetch({
    tokenResponder: () =>
      jsonResponse({
        access_token: "access-token-2",
        expires_in: 3600,
        token_type: "Bearer",
      }),
  });
  const client = await makeClient(mock);

  const tokens = await client.refreshTokens({ refreshToken: "refresh-token-1" });
  assert.equal(tokens.accessToken, "access-token-2");
  assert.equal(tokens.refreshToken, undefined);
});

test("token endpoint errors surface as OidcError with provider fields preserved", async () => {
  const mock = makeMockFetch({
    tokenResponder: () =>
      jsonResponse(
        { error: "invalid_grant", error_description: "Refresh Token has been revoked" },
        400,
      ),
  });
  const client = await makeClient(mock);

  await assert.rejects(
    client.refreshTokens({ refreshToken: "revoked" }),
    (err) => {
      assert.equal(err.name, "OidcError");
      assert.equal(err.error, "invalid_grant");
      assert.equal(err.errorDescription, "Refresh Token has been revoked");
      assert.equal(err.status, 400);
      return true;
    },
  );
});

test("passkey-add URL targets the domain origin + /passkeys/add with PKCE params", async () => {
  const mock = makeMockFetch();
  const client = await makeClient(mock);

  const url = await client.buildPasskeyAddUrl({
    state: "state-9",
    codeChallenge: "challenge-9",
  });

  assert.equal(url.origin, "https://auth.mcdiving.org");
  assert.equal(url.pathname, "/passkeys/add");
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("client_id"), "test-client");
  assert.equal(
    url.searchParams.get("redirect_uri"),
    "https://app.example.com/api/auth/callback",
  );
  assert.equal(url.searchParams.get("scope"), "openid email profile");
  assert.equal(url.searchParams.get("state"), "state-9");
  assert.equal(url.searchParams.get("code_challenge"), "challenge-9");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
});

test("verifyIdToken verifies a real signed token against the discovered JWKS", async () => {
  const jose = await import("jose");
  const { publicKey, privateKey } = await jose.generateKeyPair("RS256");
  const jwk = await jose.exportJWK(publicKey);
  jwk.kid = "test-kid";
  jwk.alg = "RS256";
  jwk.use = "sig";

  const idToken = await new jose.SignJWT({
    email: "user@example.com",
    nonce: "nonce-1",
  })
    .setProtectedHeader({ alg: "RS256", kid: "test-kid" })
    .setIssuer(ISSUER)
    .setAudience("test-client")
    .setSubject("user-123")
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(privateKey);

  const mock = makeMockFetch({ jwks: { keys: [jwk] } });
  const client = await makeClient(mock);

  const claims = await client.verifyIdToken(idToken, { nonce: "nonce-1" });
  assert.equal(claims.sub, "user-123");
  assert.equal(claims.email, "user@example.com");

  await assert.rejects(client.verifyIdToken(idToken, { nonce: "wrong" }), (err) => {
    assert.equal(err.name, "OidcError");
    return true;
  });
});
