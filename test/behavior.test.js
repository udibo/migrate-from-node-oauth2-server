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
const PUBLIC_CLIENT = { id: "public-client", redirectUri: "http://localhost:3004/callback" };
const ALICE = { id: "user-alice", username: "alice", password: "alice-password" };
const LIFETIME_SECONDS = 3;
const ISSUER = "http://issuer.test";
const VERIFIER = crypto.randomBytes(32).toString("base64url");
const CHALLENGE = crypto.createHash("sha256").update(VERIFIER).digest("base64url");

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
  const params = {
    response_type: "code",
    client_id: CLIENT.id,
    redirect_uri: CLIENT.redirectUri,
    scope: "read write",
    state: crypto.randomBytes(8).toString("hex"),
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
    ...overrides,
  };
  for (const [name, value] of Object.entries(params)) {
    if (value === undefined) {
      delete params[name];
    }
  }
  return params;
}

function sessionCookie(response) {
  const header = response.headers.get("set-cookie");
  return header ? header.split(";")[0] : undefined;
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

function authorizeRequest(params, cookie) {
  const query = typeof params === "string" ? params : new URLSearchParams(params);
  return fetch(`${baseUrl}/oauth/authorize?${query}`, {
    redirect: "manual",
    headers: cookie ? { cookie } : {},
  });
}

async function authorizePage(params) {
  const response = await authorizeRequest(params);
  assert.equal(response.status, 200);
  return { html: await response.text(), cookie: sessionCookie(response) };
}

// Loads the authorization page and submits its form as rendered, with the
// user's credentials and the given button. A refusal from the page or the form
// is returned as it is; otherwise the browser follows the form's redirect back
// to the authorization endpoint, and that answer is returned.
async function submitAuthorizePage(params, { user = ALICE, allow = "true" } = {}) {
  const page = await authorizeRequest(params);
  if (page.status !== 200) {
    return page;
  }
  const cookie = sessionCookie(page);
  const form = await post(
    "/oauth/authorize",
    {
      ...hiddenFields(await page.text()),
      username: user.username,
      password: user.password,
      allow,
    },
    { cookie }
  );
  if (form.status !== 303) {
    return form;
  }
  return fetch(new URL(form.headers.get("location"), baseUrl), {
    redirect: "manual",
    headers: { cookie: sessionCookie(form) || cookie },
  });
}

function callbackOf(response, redirectUri = CLIENT.redirectUri) {
  assert.equal(response.status, 302);
  const callback = new URL(response.headers.get("location"));
  assert.equal(callback.origin + callback.pathname, redirectUri);
  assert.equal(callback.searchParams.get("iss"), ISSUER);
  return callback.searchParams;
}

async function authorizationCode(overrides) {
  const params = authorizeParams(overrides);
  const callback = callbackOf(await submitAuthorizePage(params), params.redirect_uri);
  assert.equal(callback.get("state"), params.state);
  return callback.get("code");
}

function exchangeCode(
  code,
  { client = CLIENT, redirectUri = CLIENT.redirectUri, verifier = VERIFIER, extra = {} } = {}
) {
  const params = { grant_type: "authorization_code", code, redirect_uri: redirectUri, ...extra };
  if (verifier) {
    params.code_verifier = verifier;
  }
  return post("/oauth/token", params, { authorization: basic(client) });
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
  process.env.ISSUER = ISSUER;
  process.env.ACCESS_TOKEN_LIFETIME = String(LIFETIME_SECONDS);
  process.env.REFRESH_TOKEN_LIFETIME = String(LIFETIME_SECONDS);
  process.env.AUTHORIZATION_CODE_LIFETIME = String(LIFETIME_SECONDS);
  process.env.SIGN_IN_LIFETIME = String(LIFETIME_SECONDS);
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
  test("renders a form carrying only the request's id", async () => {
    const { html, cookie } = await authorizePage(authorizeParams());
    assert.match(html, /<strong>Client:<\/strong> example-client/);
    assert.match(html, /<strong>Scope:<\/strong> read write/);
    assert.match(html, /<form method="post" action="\/oauth\/authorize">/);
    assert.match(html, /name="username"/);
    assert.match(html, /name="password"/);
    assert.deepEqual(Object.keys(hiddenFields(html)), ["consent"]);
    assert.ok(cookie);
  });

  test("escapes the scope it echoes", async () => {
    const { html } = await authorizePage(
      authorizeParams({ scope: "read <script>alert('x')</script>" })
    );
    assert.doesNotMatch(html, /<script>/);
    assert.match(
      html,
      /<strong>Scope:<\/strong> read &lt;script&gt;alert\(&#39;x&#39;\)&lt;\/script&gt;/
    );
  });

  test("names the client and scope the server reads, however the query is split", async () => {
    const decoys = ["client_id%5B%5D=example-client", "scope%5B%5D=read"];
    while (decoys.length < 1000) {
      decoys.push(`filler${decoys.length}=`);
    }
    const params = authorizeParams({
      client_id: OTHER_CLIENT.id,
      redirect_uri: OTHER_CLIENT.redirectUri,
      scope: "read write",
    });
    const query = `${decoys.join("&")}&${new URLSearchParams(params)}`;
    const page = await authorizeRequest(query);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /<strong>Client:<\/strong> other-client</);
    assert.match(html, /<strong>Scope:<\/strong> read write</);

    const cookie = sessionCookie(page);
    const form = await post(
      "/oauth/authorize",
      { ...hiddenFields(html), username: ALICE.username, password: ALICE.password, allow: "true" },
      { cookie }
    );
    const back = await fetch(new URL(form.headers.get("location"), baseUrl), {
      redirect: "manual",
      headers: { cookie: sessionCookie(form) },
    });
    const code = callbackOf(back, OTHER_CLIENT.redirectUri).get("code");
    const tokens = await json(
      await exchangeCode(code, { client: OTHER_CLIENT, redirectUri: OTHER_CLIENT.redirectUri })
    );
    assert.equal(tokens.body.scope, "read write");
  });

  test("checks the client before it renders", async () => {
    const response = await authorizeRequest(
      authorizeParams({ client_id: 'client"><script>alert(1)</script>' })
    );
    assert.equal(response.status, 401);
    assert.equal((await response.json()).error, "invalid_client");
  });
});

describe("authorization", () => {
  test("redirects to the client with a code, its state and the issuer", async () => {
    const params = authorizeParams();
    const callback = callbackOf(await submitAuthorizePage(params));
    assert.equal(callback.get("state"), params.state);
    assert.match(callback.get("code"), /^[0-9a-f]{32}$/);
  });

  test("uses the registered redirect URI when the request names none", async () => {
    const callback = callbackOf(
      await submitAuthorizePage(authorizeParams({ redirect_uri: undefined }))
    );
    assert.ok(callback.get("code"));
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

  test("returns a denial to the client as access_denied", async () => {
    const params = authorizeParams();
    const callback = callbackOf(await submitAuthorizePage(params, { allow: "false" }));
    assert.equal(callback.get("error"), "access_denied");
    assert.equal(callback.get("state"), params.state);
    assert.equal(callback.has("code"), false);
  });

  test("refuses a form posted without the page's session", async () => {
    const { html } = await authorizePage(authorizeParams());
    const response = await post("/oauth/authorize", {
      ...hiddenFields(html),
      username: ALICE.username,
      password: ALICE.password,
      allow: "true",
    });
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("location"), null);
  });

  test("refuses a form whose request id the session did not issue", async () => {
    const page = await authorizeRequest(authorizeParams());
    const response = await post(
      "/oauth/authorize",
      { consent: crypto.randomUUID(), username: ALICE.username, password: ALICE.password, allow: "true" },
      { cookie: sessionCookie(page) }
    );
    assert.equal(response.status, 400);
  });

  test("spends an approval once, and only on the request it approved", async () => {
    const params = authorizeParams();
    const page = await authorizeRequest(params);
    const cookie = sessionCookie(page);
    const form = await post(
      "/oauth/authorize",
      { ...hiddenFields(await page.text()), username: ALICE.username, password: ALICE.password, allow: "true" },
      { cookie }
    );
    assert.equal(form.status, 303);
    const approved = sessionCookie(form);
    assert.ok(approved, "approving starts a new session");
    assert.notEqual(approved, cookie, "approving starts a new session");

    const other = await authorizeRequest({ ...params, scope: "read" }, approved);
    assert.equal(other.status, 200, "another request gets the page, not a code");

    const original = await authorizeRequest(params, approved);
    assert.equal(original.status, 200, "rendering the other request spent the approval");
  });

  for (const control of [{ prompt: "login" }, { max_age: "0" }, { max_age: "60" }, { prompt: "consent" }]) {
    test(`issues a code for ${new URLSearchParams(control)}, since every approval takes the password`, async () => {
      const callback = callbackOf(await submitAuthorizePage(authorizeParams(control)));
      assert.ok(callback.get("code"), callback.get("error_description"));
    });
  }

  test("answers prompt=none with login_required instead of the page", async () => {
    const callback = callbackOf(await authorizeRequest(authorizeParams({ prompt: "none" })));
    assert.equal(callback.get("error"), "login_required");
  });

  test("keeps a pending sign-in for the sign-in lifetime only", async () => {
    const page = await authorizeRequest(authorizeParams());
    const expires = Date.parse(page.headers.get("set-cookie").match(/Expires=([^;]+)/)[1]);
    const seconds = (expires - Date.now()) / 1000;
    assert.ok(seconds > 0 && seconds <= LIFETIME_SECONDS + 1, `the cookie expires in ${seconds}s`);
  });

  test("refuses a request without state, returning the error to the client", async () => {
    const callback = callbackOf(await authorizeRequest(authorizeParams({ state: undefined })));
    assert.equal(callback.get("error"), "invalid_request");
    assert.equal(callback.has("code"), false);
  });

  test("refuses a redirect URI the client did not register, without redirecting to it", async () => {
    const response = await authorizeRequest(
      authorizeParams({ redirect_uri: "http://attacker.example/callback" })
    );
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("location"), null);
    assert.equal((await response.json()).error, "unauthorized_client");
  });

  test("refuses another client's redirect URI", async () => {
    const response = await authorizeRequest(
      authorizeParams({ redirect_uri: OTHER_CLIENT.redirectUri })
    );
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("location"), null);
    assert.equal((await response.json()).error, "unauthorized_client");
  });

  test("refuses an unknown client", async () => {
    const response = await authorizeRequest(authorizeParams({ client_id: "unknown-client" }));
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("location"), null);
    assert.equal((await response.json()).error, "invalid_client");
  });

  test("refuses a scope outside read and write", async () => {
    const callback = callbackOf(await submitAuthorizePage(authorizeParams({ scope: "read admin" })));
    assert.equal(callback.get("error"), "invalid_scope");
    assert.equal(callback.has("code"), false);
  });

  test("grants read to a request without a scope", async () => {
    const tokens = await userTokens({ scope: undefined });
    assert.equal(tokens.scope, "read");
  });

  test("refuses a response type other than code", async () => {
    const callback = callbackOf(await authorizeRequest(authorizeParams({ response_type: "token" })));
    assert.equal(callback.get("error"), "unsupported_response_type");
    assert.equal(callback.has("code"), false);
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

  test("accepts a code only once, and a replay revokes what it issued", async () => {
    const code = await authorizationCode();
    const first = await json(await exchangeCode(code));
    assert.equal(first.status, 200);
    const replay = await json(await exchangeCode(code));
    assert.equal(replay.status, 400);
    assert.equal(replay.body.error, "invalid_grant");
    assert.equal((await getProtected(first.body.access_token)).status, 401);
    assert.equal((await refresh(first.body.refresh_token)).status, 400);
  });

  test("a replayed code also ends the tokens refreshed from it", async () => {
    const code = await authorizationCode();
    const first = await json(await exchangeCode(code));
    const rotated = await json(await refresh(first.body.refresh_token));
    assert.equal(rotated.status, 200);
    assert.equal((await exchangeCode(code)).status, 400);
    assert.equal((await getProtected(rotated.body.access_token)).status, 401);
    assert.equal((await refresh(rotated.body.refresh_token)).status, 400);
  });

  test("refuses a code exchanged with a different redirect URI", async () => {
    const result = await json(
      await exchangeCode(await authorizationCode(), {
        redirectUri: "http://localhost:3000/elsewhere",
      })
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
  });

  test("refuses a code exchanged without its redirect URI", async () => {
    const code = await authorizationCode();
    const result = await json(
      await post(
        "/oauth/token",
        { grant_type: "authorization_code", code, code_verifier: VERIFIER },
        { authorization: basic(CLIENT) }
      )
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
  });

  test("refuses a code exchanged by another client, and spends it", async () => {
    const code = await authorizationCode();
    const result = await json(
      await exchangeCode(code, { client: OTHER_CLIENT, redirectUri: CLIENT.redirectUri })
    );
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
    const retry = await json(await exchangeCode(code));
    assert.equal(retry.status, 400);
    assert.equal(retry.body.error, "invalid_grant");
  });

  test("refuses a wrong client secret with 401", async () => {
    const code = await authorizationCode();
    const result = await json(
      await post(
        "/oauth/token",
        { grant_type: "authorization_code", code, redirect_uri: CLIENT.redirectUri, code_verifier: VERIFIER },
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
        code_verifier: VERIFIER,
      })
    );
    assert.equal(result.status, 401);
    assert.equal(result.body.error, "invalid_client");
  });

  test("refuses an unknown code", async () => {
    const result = await json(await exchangeCode("0".repeat(32)));
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_grant");
  });

  for (const grantType of ["password", "client_credentials"]) {
    test(`refuses the ${grantType} grant, which the server does not offer`, async () => {
      const result = await json(
        await post(
          "/oauth/token",
          { grant_type: grantType, username: ALICE.username, password: ALICE.password },
          { authorization: basic(CLIENT) }
        )
      );
      assert.equal(result.status, 400);
      assert.equal(result.body.error, "unsupported_grant_type");
    });
  }
});

describe("PKCE", () => {
  test("refuses an authorization request without a code_challenge", async () => {
    const callback = callbackOf(
      await submitAuthorizePage(
        authorizeParams({ code_challenge: undefined, code_challenge_method: undefined })
      )
    );
    assert.equal(callback.get("error"), "invalid_request");
    assert.equal(callback.has("code"), false);
  });

  test("refuses the plain challenge method", async () => {
    const callback = callbackOf(
      await authorizeRequest(authorizeParams({ code_challenge: VERIFIER, code_challenge_method: "plain" }))
    );
    assert.equal(callback.get("error"), "invalid_request");
  });

  test("refuses a code exchanged without its verifier", async () => {
    const result = await json(await exchangeCode(await authorizationCode(), { verifier: null }));
    assert.equal(result.status, 400);
    assert.equal(result.body.error, "invalid_request");
  });

  test("refuses a code exchanged with another verifier", async () => {
    const result = await json(
      await exchangeCode(await authorizationCode(), {
        verifier: crypto.randomBytes(32).toString("base64url"),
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

  test("refuses a refresh that asks for more scope, and leaves the refresh token usable", async () => {
    const tokens = await userTokens({ scope: "read" });
    const widened = await json(
      await refresh(tokens.refresh_token, { extra: { scope: "read write" } })
    );
    assert.equal(widened.status, 400);
    assert.equal(widened.body.error, "invalid_scope");
    const retry = await json(await refresh(tokens.refresh_token));
    assert.equal(retry.status, 200);
    assert.equal(retry.body.scope, "read");
  });

  test("narrows the scope when the refresh asks for less", async () => {
    const tokens = await userTokens();
    const result = await json(await refresh(tokens.refresh_token, { extra: { scope: "read" } }));
    assert.equal(result.status, 200);
    assert.equal(result.body.scope, "read");
  });

  test("accepts a refresh token only once, and a replay ends its successor", async () => {
    const tokens = await userTokens();
    const rotated = await json(await refresh(tokens.refresh_token));
    assert.equal(rotated.status, 200);
    const replay = await json(await refresh(tokens.refresh_token));
    assert.equal(replay.status, 400);
    assert.equal(replay.body.error, "invalid_grant");
    assert.equal((await getProtected(rotated.body.access_token)).status, 401);
    assert.equal((await refresh(rotated.body.refresh_token)).status, 400);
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

describe("revocation and introspection", () => {
  function revoke(token, client = CLIENT) {
    return post("/oauth/revoke", { token }, { authorization: basic(client) });
  }

  function introspect(token, client = CLIENT) {
    return post("/oauth/introspect", { token }, { authorization: basic(client) });
  }

  test("revokes a refresh token and the access token issued with it", async () => {
    const tokens = await userTokens();
    assert.equal((await revoke(tokens.refresh_token)).status, 200);
    assert.equal((await getProtected(tokens.access_token)).status, 401);
    assert.equal((await refresh(tokens.refresh_token)).status, 400);
  });

  test("leaves another client's token alone", async () => {
    const tokens = await userTokens();
    assert.equal((await revoke(tokens.access_token, OTHER_CLIENT)).status, 200);
    assert.equal((await getProtected(tokens.access_token)).status, 200);
  });

  test("describes a token only to the client it was issued to", async () => {
    const tokens = await userTokens();
    const own = await json(await introspect(tokens.access_token));
    assert.equal(own.status, 200);
    assert.equal(own.body.active, true);
    assert.equal(own.body.scope, "read write");
    const other = await json(await introspect(tokens.access_token, OTHER_CLIENT));
    assert.deepEqual(other.body, { active: false });
  });

  test("refuses a public client, even about its own token", async () => {
    const params = authorizeParams({
      client_id: PUBLIC_CLIENT.id,
      redirect_uri: PUBLIC_CLIENT.redirectUri,
    });
    const code = callbackOf(await submitAuthorizePage(params), PUBLIC_CLIENT.redirectUri).get("code");
    const tokens = await json(
      await post("/oauth/token", {
        grant_type: "authorization_code",
        client_id: PUBLIC_CLIENT.id,
        code,
        redirect_uri: PUBLIC_CLIENT.redirectUri,
        code_verifier: VERIFIER,
      })
    );
    assert.equal(tokens.status, 200);
    const result = await json(
      await post("/oauth/introspect", { token: tokens.body.access_token, client_id: PUBLIC_CLIENT.id })
    );
    assert.equal(result.status, 401);
    assert.equal(result.body.error, "invalid_client");
  });

  test("publishes its metadata", async () => {
    const result = await json(await fetch(baseUrl + "/.well-known/oauth-authorization-server"));
    assert.equal(result.status, 200);
    assert.equal(result.body.issuer, ISSUER);
    assert.equal(result.body.token_endpoint, ISSUER + "/oauth/token");
    assert.deepEqual(result.body.code_challenge_methods_supported, ["S256"]);
  });
});

describe("expiry", () => {
  test("expires codes, access tokens, refresh tokens and pending sign-ins after their lifetime", async () => {
    const pending = await authorizeRequest(authorizeParams());
    const pendingCookie = sessionCookie(pending);
    const pendingFields = hiddenFields(await pending.text());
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

    const late = await post(
      "/oauth/authorize",
      { ...pendingFields, username: ALICE.username, password: ALICE.password, allow: "true" },
      { cookie: pendingCookie }
    );
    assert.equal(late.status, 400);
  });
});
