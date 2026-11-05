/**
 * The provider's behaviour, driven over HTTP. Every later step of the
 * migration keeps these passing; a step changes one only where it changes the
 * protocol on purpose, and says so. The tests reach the app only through HTTP
 * and its environment, never its store, so a later step's storage can differ.
 */

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { after, before, describe, test } = require("node:test");
const { setTimeout: wait } = require("node:timers/promises");

const CLIENT = {
  id: "example-client",
  secret: "example-secret",
  redirectUri: "http://localhost:3000/callback",
};
const OTHER_CLIENT = {
  id: "other-client",
  secret: "other-secret",
  redirectUri: "http://localhost:3002/callback",
};
const ALICE = { id: "user-alice", username: "alice", password: "alice-password" };
const LIFETIME_SECONDS = 3;

let server;
let baseUrl;

function basic(client, secret = client.secret) {
  return "Basic " + Buffer.from(`${client.id}:${secret}`).toString("base64");
}

function post(pathname, params, headers = {}) {
  return fetch(baseUrl + pathname, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(params),
  });
}

async function json(response) {
  return { status: response.status, body: await response.json() };
}

function authorizeParams(overrides = {}) {
  return {
    response_type: "code",
    client_id: CLIENT.id,
    redirect_uri: CLIENT.redirectUri,
    scope: "read write",
    state: crypto.randomBytes(8).toString("hex"),
    ...overrides,
  };
}

function decodeHtml(value) {
  return value
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&#34;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
}

function hiddenFields(html) {
  const fields = {};
  for (const [, name, value] of html.matchAll(
    /<input type="hidden" name="([^"]*)" value="([^"]*)" \/>/g
  )) {
    fields[name] = decodeHtml(value);
  }
  return fields;
}

async function authorizePage(params) {
  const response = await fetch(
    `${baseUrl}/oauth/authorize?${new URLSearchParams(params)}`
  );
  assert.equal(response.status, 200);
  return response.text();
}

// Loads the authorization page, then submits its form as rendered, with the
// user's credentials and the given button.
async function submitAuthorizePage(params, { user = ALICE, allow = "true" } = {}) {
  const fields = hiddenFields(await authorizePage(params));
  return post("/oauth/authorize", {
    ...fields,
    username: user.username,
    password: user.password,
    allow,
  });
}

async function authorizationCode(overrides) {
  const params = authorizeParams(overrides);
  const response = await submitAuthorizePage(params);
  assert.equal(response.status, 302);
  const callback = new URL(response.headers.get("location"));
  assert.equal(callback.origin + callback.pathname, params.redirect_uri);
  assert.equal(callback.searchParams.get("state"), params.state);
  return callback.searchParams.get("code");
}

function exchangeCode(code, { client = CLIENT, redirectUri = CLIENT.redirectUri, extra = {} } = {}) {
  return post(
    "/oauth/token",
    { grant_type: "authorization_code", code, redirect_uri: redirectUri, ...extra },
    { authorization: basic(client) }
  );
}

function refresh(refreshToken, { client = CLIENT, extra = {} } = {}) {
  return post(
    "/oauth/token",
    { grant_type: "refresh_token", refresh_token: refreshToken, ...extra },
    { authorization: basic(client) }
  );
}

async function userTokens(overrides) {
  const result = await json(await exchangeCode(await authorizationCode(overrides)));
  assert.equal(result.status, 200);
  return result.body;
}

function getProtected(accessToken) {
  return fetch(baseUrl + "/protected", {
    headers: accessToken ? { authorization: `Bearer ${accessToken}` } : {},
  });
}

function assertNoCode(response) {
  const location = response.headers.get("location");
  if (location) {
    assert.equal(new URL(location).searchParams.has("code"), false);
  }
}

before(async () => {
  process.env.ACCESS_TOKEN_LIFETIME = String(LIFETIME_SECONDS);
  process.env.REFRESH_TOKEN_LIFETIME = String(LIFETIME_SECONDS);
  process.env.AUTHORIZATION_CODE_LIFETIME = String(LIFETIME_SECONDS);
  const app = require("../index.js");
  await new Promise((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

describe("authorization page", () => {
  test("renders a form carrying the authorization request", async () => {
    const params = authorizeParams();
    const html = await authorizePage(params);
    assert.match(html, /<strong>Client:<\/strong> example-client/);
    assert.match(html, /<form method="post" action="\/oauth\/authorize">/);
    assert.match(html, /name="username"/);
    assert.match(html, /name="password"/);
    assert.deepEqual(hiddenFields(html), {
      client_id: params.client_id,
      redirect_uri: params.redirect_uri,
      response_type: params.response_type,
      scope: params.scope,
      state: params.state,
    });
  });

  test("escapes every request value it echoes", async () => {
    const payload = '"><script>alert(1)</script>';
    const params = {
      client_id: `client${payload}`,
      redirect_uri: `uri${payload}`,
      response_type: `type${payload}`,
      scope: `scope${payload}`,
      state: `state${payload}`,
    };
    const html = await authorizePage(params);
    assert.doesNotMatch(html, /<script>/);
    assert.match(html, /<strong>Client:<\/strong> client&#34;&gt;&lt;script&gt;/);
    assert.match(html, /<strong>Scope:<\/strong> scope&#34;&gt;&lt;script&gt;/);
    assert.deepEqual(hiddenFields(html), params);
  });
});

describe("authorization", () => {
  test("redirects to the client with a code and its state", async () => {
    const params = authorizeParams();
    const response = await submitAuthorizePage(params);
    assert.equal(response.status, 302);
    const callback = new URL(response.headers.get("location"));
    assert.equal(callback.origin + callback.pathname, CLIENT.redirectUri);
    assert.equal(callback.searchParams.get("state"), params.state);
    assert.match(callback.searchParams.get("code"), /^[0-9a-f]{32}$/);
  });

  test("uses the registered redirect URI when the request names none", async () => {
    const params = authorizeParams();
    delete params.redirect_uri;
    const response = await post("/oauth/authorize", {
      ...params,
      username: ALICE.username,
      password: ALICE.password,
      allow: "true",
    });
    assert.equal(response.status, 302);
    const callback = new URL(response.headers.get("location"));
    assert.equal(callback.origin + callback.pathname, CLIENT.redirectUri);
    assert.ok(callback.searchParams.get("code"));
  });

  test("refuses a wrong password without issuing a code", async () => {
    const response = await submitAuthorizePage(authorizeParams(), {
      user: { username: ALICE.username, password: "wrong" },
    });
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("location"), null);
    assert.deepEqual(await response.json(), { error: "Invalid credentials" });
  });

  test("refuses an unknown user without issuing a code", async () => {
    const response = await submitAuthorizePage(authorizeParams(), {
      user: { username: "mallory", password: "mallory-password" },
    });
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("location"), null);
  });

  test("issues no code when the user denies access", async () => {
    const response = await submitAuthorizePage(authorizeParams(), { allow: "false" });
    assert.equal(response.status, 403);
    assert.equal(response.headers.get("location"), null);
    assert.deepEqual(await response.json(), { error: "Access denied" });
  });

  test("refuses a request without state", async () => {
    const params = authorizeParams();
    delete params.state;
    const response = await submitAuthorizePage(params);
    assert.equal(response.status, 400);
    assertNoCode(response);
    assert.equal((await response.json()).error, "invalid_request");
  });

  test("refuses a redirect URI the client did not register, without redirecting to it", async () => {
    const response = await submitAuthorizePage(
      authorizeParams({ redirect_uri: "http://attacker.example/callback" })
    );
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("location"), null);
    assert.equal((await response.json()).error, "invalid_client");
  });

  test("refuses another client's redirect URI", async () => {
    const response = await submitAuthorizePage(
      authorizeParams({ redirect_uri: OTHER_CLIENT.redirectUri })
    );
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("location"), null);
    assert.equal((await response.json()).error, "invalid_client");
  });

  test("refuses an unknown client", async () => {
    const response = await submitAuthorizePage(authorizeParams({ client_id: "unknown-client" }));
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("location"), null);
    assert.equal((await response.json()).error, "invalid_client");
  });

  test("refuses a scope outside read and write", async () => {
    const response = await submitAuthorizePage(authorizeParams({ scope: "read admin" }));
    assert.equal(response.status, 400);
    assertNoCode(response);
    assert.equal((await response.json()).error, "invalid_scope");
  });

  test("fails a request without a scope as a server error", async () => {
    const params = authorizeParams();
    delete params.scope;
    const response = await submitAuthorizePage(params);
    assert.equal(response.status, 503);
    assertNoCode(response);
    assert.equal((await response.json()).error, "server_error");
  });

  test("refuses a response type other than code", async () => {
    const response = await submitAuthorizePage(authorizeParams({ response_type: "token" }));
    assert.equal(response.status, 400);
    assertNoCode(response);
    assert.equal((await response.json()).error, "unsupported_response_type");
  });
});

describe("code exchange", () => {
  test("issues bearer access and refresh tokens for a code", async () => {
    const result = await json(await exchangeCode(await authorizationCode()));
    assert.equal(result.status, 200);
    assert.equal(result.body.token_type, "Bearer");
    assert.match(result.body.access_token, /^[0-9a-f]{64}$/);
    assert.match(result.body.refresh_token, /^[0-9a-f]{64}$/);
    assert.ok(
      [LIFETIME_SECONDS - 1, LIFETIME_SECONDS].includes(result.body.expires_in),
      `expires_in ${result.body.expires_in} is the remaining whole seconds of ${LIFETIME_SECONDS}`
    );
    assert.equal(result.body.scope, "read write");
  });

  test("grants the scope the user approved", async () => {
    const tokens = await userTokens({ scope: "read" });
    assert.equal(tokens.scope, "read");
  });

  test("accepts a code only once", async () => {
    const code = await authorizationCode();
    assert.equal((await exchangeCode(code)).status, 200);
    const replay = await json(await exchangeCode(code));
    assert.equal(replay.status, 400);
    assert.equal(replay.body.error, "invalid_grant");
  });

  test("refuses a code exchanged with a different redirect URI", async () => {
    const result = await json(
      await exchangeCode(await authorizationCode(), {
        redirectUri: "http://localhost:3000/elsewhere",
      })
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_request");
  });

  test("refuses a code exchanged without its redirect URI", async () => {
    const code = await authorizationCode();
    const result = await json(
      await post(
        "/oauth/token",
        { grant_type: "authorization_code", code },
        { authorization: basic(CLIENT) }
      )
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_request");
  });

  test("refuses a code exchanged by another client", async () => {
    const result = await json(
      await exchangeCode(await authorizationCode(), {
        client: OTHER_CLIENT,
        redirectUri: CLIENT.redirectUri,
      })
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
  });

  test("refuses a wrong client secret with 401", async () => {
    const code = await authorizationCode();
    const result = await json(
      await post(
        "/oauth/token",
        { grant_type: "authorization_code", code, redirect_uri: CLIENT.redirectUri },
        { authorization: basic(CLIENT, "wrong-secret") }
      )
    );
    assert.equal(result.status, 401);
    assert.equal(result.body.error, "invalid_client");
  });

  test("refuses a client that sends no secret", async () => {
    const code = await authorizationCode();
    const result = await json(
      await post("/oauth/token", {
        grant_type: "authorization_code",
        client_id: CLIENT.id,
        code,
        redirect_uri: CLIENT.redirectUri,
      })
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_client");
  });

  test("refuses an unknown code", async () => {
    const result = await json(await exchangeCode("0".repeat(32)));
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
  });

  for (const grantType of ["password", "client_credentials"]) {
    test(`refuses the ${grantType} grant, which the clients are not given`, async () => {
      const result = await json(
        await post(
          "/oauth/token",
          { grant_type: grantType, username: ALICE.username, password: ALICE.password },
          { authorization: basic(CLIENT) }
        )
      );
      assert.equal(result.status, 400);
      assert.equal(result.body.error, "unauthorized_client");
    });
  }
});

describe("PKCE", () => {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const pkce = { code_challenge: challenge, code_challenge_method: "S256" };

  test("does not bind a code to its code_challenge: it exchanges without a verifier", async () => {
    const result = await json(await exchangeCode(await authorizationCode(pkce)));
    assert.equal(result.status, 200);
    assert.ok(result.body.access_token);
  });

  test("refuses the code_verifier that matches the challenge", async () => {
    const result = await json(
      await exchangeCode(await authorizationCode(pkce), {
        extra: { code_verifier: verifier },
      })
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
  });
});

describe("refresh", () => {
  test("exchanges a refresh token for new tokens with the same scope", async () => {
    const tokens = await userTokens();
    const result = await json(await refresh(tokens.refresh_token));
    assert.equal(result.status, 200);
    assert.equal(result.body.token_type, "Bearer");
    assert.notEqual(result.body.access_token, tokens.access_token);
    assert.notEqual(result.body.refresh_token, tokens.refresh_token);
    assert.equal(result.body.scope, "read write");
    const resource = await json(await getProtected(result.body.access_token));
    assert.equal(resource.status, 200);
    assert.equal(resource.body.accessedBy, ALICE.id);
  });

  test("keeps a narrower grant's scope on refresh", async () => {
    const tokens = await userTokens({ scope: "read" });
    const result = await json(await refresh(tokens.refresh_token));
    assert.equal(result.status, 200);
    assert.equal(result.body.scope, "read");
  });

  test("refuses a refresh that asks for more scope, and spends the refresh token", async () => {
    const tokens = await userTokens({ scope: "read" });
    const widened = await json(
      await refresh(tokens.refresh_token, { extra: { scope: "read write" } })
    );
    assert.equal(widened.status, 400);
    assert.equal(widened.body.error, "invalid_scope");
    const retry = await json(await refresh(tokens.refresh_token));
    assert.equal(retry.status, 400);
    assert.equal(retry.body.error, "invalid_grant");
  });

  test("narrows the scope when the refresh asks for less", async () => {
    const tokens = await userTokens();
    const result = await json(await refresh(tokens.refresh_token, { extra: { scope: "read" } }));
    assert.equal(result.status, 200);
    assert.equal(result.body.scope, "read");
  });

  test("accepts a refresh token only once", async () => {
    const tokens = await userTokens();
    assert.equal((await refresh(tokens.refresh_token)).status, 200);
    const replay = await json(await refresh(tokens.refresh_token));
    assert.equal(replay.status, 400);
    assert.equal(replay.body.error, "invalid_grant");
  });

  test("ends the access token issued with the refresh token", async () => {
    const tokens = await userTokens();
    assert.equal((await refresh(tokens.refresh_token)).status, 200);
    const result = await json(await getProtected(tokens.access_token));
    assert.equal(result.status, 401);
    assert.equal(result.body.error, "invalid_token");
  });

  test("refuses a refresh token presented by another client", async () => {
    const tokens = await userTokens();
    const result = await json(await refresh(tokens.refresh_token, { client: OTHER_CLIENT }));
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
    assert.equal((await refresh(tokens.refresh_token)).status, 200);
  });

  test("refuses an unknown refresh token", async () => {
    const result = await json(await refresh("0".repeat(64)));
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
  });
});

describe("resources", () => {
  test("serves the protected resource for the user's access token", async () => {
    const tokens = await userTokens();
    const result = await json(await getProtected(tokens.access_token));
    assert.equal(result.status, 200);
    assert.deepEqual(result.body, {
      message: "Protected resource accessed",
      accessedBy: ALICE.id,
    });
  });

  test("names the user who approved the code", async () => {
    const bob = { username: "bob", password: "bob-password" };
    const response = await submitAuthorizePage(authorizeParams(), { user: bob });
    const code = new URL(response.headers.get("location")).searchParams.get("code");
    const tokens = (await json(await exchangeCode(code))).body;
    assert.equal((await json(await getProtected(tokens.access_token))).body.accessedBy, "user-bob");
  });

  test("refuses the protected resource without a token", async () => {
    const response = await getProtected();
    assert.equal(response.status, 401);
  });

  test("refuses the protected resource with an unknown token", async () => {
    const result = await json(await getProtected("0".repeat(64)));
    assert.equal(result.status, 401);
    assert.equal(result.body.error, "invalid_token");
  });

  test("refuses a refresh token used as an access token", async () => {
    const tokens = await userTokens();
    const result = await json(await getProtected(tokens.refresh_token));
    assert.equal(result.status, 401);
    assert.equal(result.body.error, "invalid_token");
  });

  test("allows any origin to call the token endpoint from a browser", async () => {
    const response = await fetch(baseUrl + "/oauth/token", {
      method: "POST",
      headers: {
        origin: "http://localhost:3000",
        "content-type": "application/x-www-form-urlencoded",
        authorization: basic(CLIENT),
      },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "0".repeat(64) }),
    });
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("access-control-allow-origin"), "*");
  });

  test("serves the public resource to anyone", async () => {
    const result = await json(await fetch(baseUrl + "/public"));
    assert.equal(result.status, 200);
    assert.deepEqual(result.body, { message: "This is a public resource" });
  });
});

describe("expiry", () => {
  test("expires codes, access tokens and refresh tokens after their lifetime", async () => {
    const code = await authorizationCode();
    const tokens = await userTokens();
    assert.equal((await getProtected(tokens.access_token)).status, 200);

    await wait(LIFETIME_SECONDS * 1000 + 500);

    const exchange = await json(await exchangeCode(code));
    assert.equal(exchange.status, 400);
    assert.equal(exchange.body.error, "invalid_grant");

    const resource = await json(await getProtected(tokens.access_token));
    assert.equal(resource.status, 401);
    assert.equal(resource.body.error, "invalid_token");

    const refreshed = await json(await refresh(tokens.refresh_token));
    assert.equal(refreshed.status, 400);
    assert.equal(refreshed.body.error, "invalid_grant");
  });
});
