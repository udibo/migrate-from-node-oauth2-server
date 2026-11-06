/**
 * The app's behaviour, driven over HTTP. Every later step of the migration
 * keeps these passing; a step changes one only where it changes the protocol
 * on purpose, and says so. From step 2 on, users sign in at an identity
 * provider: the local one from idp.json, or the one AUTH_ISSUER names (see
 * test/identity-provider.js). The tests reach the app and the provider only
 * over HTTP, filling in the provider's sign-in form the way a browser would.
 */

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const { after, before, describe, test } = require("node:test");
const { setTimeout: wait } = require("node:timers/promises");
const identityProvider = require("./identity-provider");

const LONGEST_EXPIRY_WAIT_SECONDS = 60;
const SHORT_SESSION_TTL_SECONDS = 2;
const APP_PATH = require.resolve("../index.js");

let provider;
let metadata;
let server;
let baseUrl;

function sessionCookie(response) {
  const cookie = response.headers.get("set-cookie");
  return cookie ? cookie.split(";")[0] : undefined;
}

function get(pathname, cookie) {
  return fetch(baseUrl + pathname, { redirect: "manual", headers: cookie ? { cookie } : {} });
}

function basic(client) {
  return "Basic " + Buffer.from(
    `${encodeURIComponent(client.id)}:${encodeURIComponent(client.secret)}`
  ).toString("base64");
}

function getProtected(authorization) {
  return fetch(baseUrl + "/protected", { headers: authorization ? { authorization } : {} });
}

async function json(response) {
  return { status: response.status, body: await response.json() };
}

// Cookies per origin, as a browser keeps them across the provider's pages.
function cookieJar() {
  const cookies = {};
  return {
    header(url) {
      const jar = cookies[new URL(url).origin] || {};
      return Object.entries(jar).map(([name, value]) => `${name}=${value}`).join("; ");
    },
    store(url, response) {
      const origin = new URL(url).origin;
      const jar = (cookies[origin] = cookies[origin] || {});
      for (const header of response.headers.getSetCookie()) {
        const pair = header.split(";")[0];
        const separator = pair.indexOf("=");
        const name = pair.slice(0, separator).trim();
        const value = pair.slice(separator + 1).trim();
        if (!value || /;\s*max-age=0/i.test(header)) {
          delete jar[name];
        } else {
          jar[name] = value;
        }
      }
    },
  };
}

function attribute(tag, name) {
  const match = tag.match(new RegExp(`\\s${name}\\s*=\\s*"([^"]*)"`, "i"));
  return match
    ? match[1]
      .replace(/&amp;/g, "&")
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
    : undefined;
}

function forms(html) {
  return (html.match(/<form\b[\s\S]*?<\/form>/gi) || []).map((markup) => ({
    action: attribute(markup.match(/<form\b[^>]*>/i)[0], "action"),
    inputs: (markup.match(/<input\b[^>]*>/gi) || []).map((tag) => ({
      name: attribute(tag, "name"),
      value: attribute(tag, "value") || "",
      type: (attribute(tag, "type") || "text").toLowerCase(),
      autocomplete: attribute(tag, "autocomplete"),
    })),
    buttons: (markup.match(/<button\b[^>]*>/gi) || []).map((tag) => ({
      name: attribute(tag, "name"),
      value: attribute(tag, "value"),
    })),
  }));
}

const APPROVE = /^(approve|allow|accept)$/i;

// What a person does on the provider's page: sign in, or approve the request.
function fillIn(html, user) {
  const all = forms(html);
  const signIn = all.find((form) => form.inputs.some((input) => input.type === "password"));
  if (signIn) {
    const body = new URLSearchParams();
    for (const input of signIn.inputs) {
      if (!input.name) {
        continue;
      }
      if (input.type === "password") {
        body.append(input.name, user.password);
      } else if (input.autocomplete === "username" || input.name === "username" || input.name === "email") {
        body.append(input.name, user.username);
      } else if (input.type === "hidden") {
        body.append(input.name, input.value);
      }
    }
    return { action: signIn.action, body, signIn: true };
  }

  const consent = all.find((form) => form.buttons.some((button) => APPROVE.test(button.value || "")));
  if (consent) {
    const approval = new URLSearchParams();
    for (const input of consent.inputs) {
      if (input.name && input.type === "hidden") {
        approval.append(input.name, input.value);
      }
    }
    const approve = consent.buttons.find((button) => APPROVE.test(button.value || ""));
    approval.append(approve.name, approve.value);
    return { action: consent.action, body: approval, signIn: false };
  }
  return undefined;
}

/**
 * Follows the provider from an authorization URL until it redirects to the
 * app's registered callback, filling in its pages as `user`. Resolves with
 * that callback URL, or with `{ refused }` holding the page it stopped on.
 */
async function atProvider(authorizationUrl, user, jar = cookieJar()) {
  const callback = new URL(new URL(authorizationUrl).searchParams.get("redirect_uri") || process.env.AUTH_REDIRECT_URI);
  let url = authorizationUrl;
  let init;
  for (let steps = 0; steps < 20; steps += 1) {
    const response = await fetch(url, {
      redirect: "manual",
      ...init,
      headers: { cookie: jar.header(url), ...(init && init.headers) },
    });
    jar.store(url, response);
    const location = response.headers.get("location");
    if (response.status >= 300 && response.status < 400 && location) {
      const next = new URL(location, url);
      if (next.origin + next.pathname === callback.origin + callback.pathname) {
        return next;
      }
      url = next.href;
      init = undefined;
      continue;
    }
    const html = await response.text();
    const submission = response.status === 200 && fillIn(html, user);
    if (!submission || (submission.signIn && init && init.method === "POST")) {
      return { refused: { status: response.status, html } };
    }
    const from = url;
    url = new URL(submission.action || url, url).href;
    init = {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: new URL(from).origin,
        referer: from,
      },
      body: submission.body,
    };
  }
  throw new Error("The provider did not reach the callback within 20 requests");
}

/**
 * Signs in through the app as a browser would: /login, the provider's pages,
 * then the callback. Resolves with the callback's response, the session
 * cookie it set, and the cookie the browser held before it.
 */
async function signIn(redirect, user = provider.user) {
  const query = redirect === undefined ? "" : "?redirect=" + encodeURIComponent(redirect);
  const login = await get("/login" + query);
  assert.equal(login.status, 302);
  const before = sessionCookie(login);
  const authorization = new URL(login.headers.get("location"));
  const callback = await atProvider(authorization.href, user);
  assert.ok(callback instanceof URL, "the provider did not redirect to the callback");
  const response = await get("/callback" + callback.search, before);
  return { response, cookie: sessionCookie(response), before, authorization };
}

async function tokenRequest(client, params) {
  const response = await fetch(metadata.token_endpoint, {
    method: "POST",
    headers: { authorization: basic(client), "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params),
  });
  const body = await response.json();
  assert.equal(response.status, 200, JSON.stringify(body));
  return body;
}

function machineToken(client) {
  return tokenRequest(client, { grant_type: "client_credentials" });
}

// A user's tokens for this app's client, from the provider's authorization
// code flow, as any client of the API would obtain them.
async function userTokens(user = provider.user) {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const url = new URL(metadata.authorization_endpoint);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: process.env.AUTH_CLIENT_ID,
    redirect_uri: process.env.AUTH_REDIRECT_URI,
    scope: "openid profile",
    state: crypto.randomBytes(16).toString("base64url"),
    code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  const callback = await atProvider(url.href, user);
  assert.ok(callback instanceof URL, "the provider did not redirect to the callback");
  return tokenRequest(
    { id: process.env.AUTH_CLIENT_ID, secret: process.env.AUTH_CLIENT_SECRET },
    {
      grant_type: "authorization_code",
      code: callback.searchParams.get("code"),
      redirect_uri: process.env.AUTH_REDIRECT_URI,
      code_verifier: verifier,
    }
  );
}

async function listen(app) {
  const instance = http.createServer(app);
  await new Promise((resolve) => instance.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${instance.address().port}`,
    close() {
      app.locals.sessionStore.stopInterval();
      instance.closeAllConnections();
      return new Promise((resolve) => instance.close(resolve));
    },
  };
}

// A second instance of the app, loaded with some settings changed, beside the
// one the other tests use.
async function withApp(settings, use) {
  const original = require.cache[APP_PATH];
  const saved = {};
  for (const [name, value] of Object.entries(settings)) {
    saved[name] = process.env[name];
    process.env[name] = value;
  }
  let app;
  try {
    delete require.cache[APP_PATH];
    app = require(APP_PATH);
  } finally {
    require.cache[APP_PATH] = original;
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  }
  const instance = await listen(app);
  try {
    return await use(instance, app);
  } finally {
    await instance.close();
  }
}

function sessionId(cookie) {
  const signed = decodeURIComponent(cookie.slice(cookie.indexOf("=") + 1));
  return signed.slice(2, signed.lastIndexOf("."));
}

function storedSession(store, cookie) {
  return new Promise((resolve, reject) => {
    store.get(sessionId(cookie), (error, value) => (error ? reject(error) : resolve(value)));
  });
}

function storeSession(store, cookie, value) {
  return new Promise((resolve, reject) => {
    store.set(sessionId(cookie), value, (error) => (error ? reject(error) : resolve()));
  });
}

// How many sessions the store still holds, read without touching them:
// reading a session is itself what makes the store drop an expired one.
function heldSessions(store) {
  return store.store.itemCount;
}

// True when a response kept the browser's session, or set none: a refused
// callback may save the session that started it, but never starts a new one.
function startedNoSession(response, cookie) {
  const set = sessionCookie(response);
  return set === undefined || sessionId(set) === sessionId(cookie);
}

function pendingReturnTo(session) {
  const states = Object.keys(session.authRequests);
  assert.equal(states.length, 1);
  return session.authRequests[states[0]].returnTo;
}

function jwtParts(token) {
  const parts = token.split(".");
  assert.equal(parts.length, 3, "not a JWT");
  return {
    header: JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")),
    claims: JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")),
  };
}

function appStore() {
  return require(APP_PATH).locals.sessionStore;
}

before(async () => {
  provider = await identityProvider.start();
  const response = await fetch(
    new URL(".well-known/openid-configuration", process.env.AUTH_ISSUER.replace(/\/?$/, "/"))
  );
  assert.equal(response.status, 200);
  metadata = await response.json();
  process.env.SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
  server = http.createServer(require(APP_PATH));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) {
    require(APP_PATH).locals.sessionStore.stopInterval();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
  if (provider) {
    await provider.close();
  }
});

describe("public resource", () => {
  test("serves the public resource to anyone", async () => {
    assert.deepEqual(await json(await fetch(baseUrl + "/public")), {
      status: 200,
      body: { message: "This is a public resource" },
    });
  });

  test("allows any origin to call the API from a browser, and no origin to read a page", async () => {
    const preflight = await fetch(baseUrl + "/protected", {
      method: "OPTIONS",
      headers: {
        origin: "https://client.example.test",
        "access-control-request-method": "GET",
        "access-control-request-headers": "authorization",
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "*");
    assert.match(preflight.headers.get("access-control-allow-headers"), /authorization/i);
    const [api, page] = await Promise.all([
      fetch(baseUrl + "/public", { headers: { origin: "https://client.example.test" } }),
      get("/home"),
    ]);
    assert.equal(api.headers.get("access-control-allow-origin"), "*");
    assert.equal(api.headers.get("access-control-allow-credentials"), null);
    assert.equal(page.headers.get("access-control-allow-origin"), null);
  });
});

describe("sign-in", () => {
  test("sends a signed-out user to the identity provider with PKCE and state, and back to the page they asked for", async () => {
    const home = await get("/home");
    assert.equal(home.status, 302);
    assert.equal(home.headers.get("location"), "/login?redirect=%2Fhome");
    const result = await signIn("/home");
    const { authorization } = result;
    assert.equal(authorization.origin + authorization.pathname, metadata.authorization_endpoint);
    assert.equal(authorization.searchParams.get("response_type"), "code");
    assert.equal(authorization.searchParams.get("client_id"), process.env.AUTH_CLIENT_ID);
    assert.equal(authorization.searchParams.get("redirect_uri"), process.env.AUTH_REDIRECT_URI);
    assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
    assert.match(authorization.searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
    assert.ok(authorization.searchParams.get("state").length >= 16);
    assert.ok(authorization.searchParams.get("scope").split(" ").includes("openid"));
    assert.equal(result.response.status, 302);
    assert.equal(result.response.headers.get("location"), "/home");
    const page = await get("/home", result.cookie);
    assert.equal(page.status, 200);
    assert.match(await page.text(), new RegExp(`Signed in as ${provider.user.username}`));
  });

  test("starts a new HttpOnly SameSite=Lax session at sign-in and stops honouring the one that started it", async () => {
    const result = await signIn("/home");
    const header = result.response.headers.get("set-cookie");
    assert.match(header, /;\s*SameSite=Lax/i);
    assert.match(header, /;\s*HttpOnly/i);
    assert.ok(result.before);
    assert.ok(result.cookie);
    assert.notEqual(result.cookie, result.before);
    const [old, current] = await Promise.all([get("/home", result.before), get("/home", result.cookie)]);
    assert.equal(old.status, 302);
    assert.equal(old.headers.get("location"), "/login?redirect=%2Fhome");
    assert.equal(current.status, 200);
  });

  test("only returns to a path on this site after sign-in", async () => {
    const targets = [
      "//evil.example/",
      "/\\evil.example/",
      "https://evil.example/",
      "/.//evil.example/",
      "/x/..//evil.example/",
      "/%2e//evil.example/",
      "/./\\evil.example/",
      "/public?from=login",
    ];
    const locations = await Promise.all(targets.map(async (target) => {
      const result = await signIn(target);
      assert.equal(result.response.status, 302);
      return result.response.headers.get("location");
    }));
    assert.deepEqual(locations, ["/home", "/home", "/home", "/home", "/home", "/home", "/home", "/public?from=login"]);
  });

  test("records only a path on this site as where to return after sign-in", async () => {
    const targets = ["//evil.example/", "https://evil.example/", "/x/..//evil.example/", "/public?from=login"];
    const recorded = await Promise.all(targets.map(async (target) => {
      const response = await get("/login?redirect=" + encodeURIComponent(target));
      assert.equal(response.status, 302);
      return pendingReturnTo(await storedSession(appStore(), sessionCookie(response)));
    }));
    assert.deepEqual(recorded, ["/home", "/home", "/home", "/public?from=login"]);
  });

  test("returns only to a path on this site after sign-in, whatever the pending sign-in recorded", async () => {
    const store = appStore();
    const login = await get("/login?redirect=%2Fpublic");
    const cookie = sessionCookie(login);
    const session = await storedSession(store, cookie);
    session.authRequests[Object.keys(session.authRequests)[0]].returnTo = "//evil.example/";
    await storeSession(store, cookie, session);
    const callback = await atProvider(login.headers.get("location"), provider.user);
    const response = await get("/callback" + callback.search, cookie);
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("location"), "/home");
  });

  test("refuses a wrong password at the identity provider, which then sends no code to the app", async () => {
    const login = await get("/login");
    assert.equal(login.status, 302);
    const outcome = await atProvider(login.headers.get("location"), {
      username: provider.user.username,
      password: "wrong-password",
    });
    assert.ok(!(outcome instanceof URL), "the provider redirected to the callback");
    assert.ok(outcome.refused.status >= 200 && outcome.refused.status < 500);
  });

  test("refuses a callback for a sign-in this browser did not start, leaving the code unspent", async () => {
    const attackerLogin = await get("/login");
    const attacker = sessionCookie(attackerLogin);
    const callback = await atProvider(attackerLogin.headers.get("location"), provider.user);
    const victim = sessionCookie(await get("/login"));
    const responses = await Promise.all([
      get("/callback" + callback.search, victim),
      get("/callback" + callback.search),
    ]);
    assert.deepEqual(responses.map((r) => [r.status, sessionCookie(r)]), [[400, undefined], [400, undefined]]);
    assert.equal((await get("/home", victim)).status, 302);
    const genuine = await get("/callback" + callback.search, attacker);
    assert.equal(genuine.status, 302);
    assert.equal(genuine.headers.get("location"), "/home");
  });

  test("refuses a callback with an unknown state, an error or no code, starting no session", async () => {
    const login = await get("/login");
    const cookie = sessionCookie(login);
    const state = new URL(login.headers.get("location")).searchParams.get("state");
    const iss = encodeURIComponent(metadata.issuer);
    const responses = await Promise.all([
      get(`/callback?code=forged&state=forged&iss=${iss}`, cookie),
      get(`/callback?code=forged&state=__proto__&iss=${iss}`, cookie),
      get(`/callback?error=access_denied&state=${state}&iss=${iss}`, cookie),
      get(`/callback?state=${state}&iss=${iss}`, cookie),
    ]);
    assert.deepEqual(responses.map((response) => {
      const set = sessionCookie(response);
      return [response.status, set === undefined || sessionId(set) === sessionId(cookie)];
    }), [[400, true], [400, true], [400, true], [400, true]]);
    assert.equal((await get("/home", cookie)).status, 302);
  });

  test("refuses a callback that names another issuer, then still completes the genuine one", async () => {
    const login = await get("/login");
    const cookie = sessionCookie(login);
    const callback = await atProvider(login.headers.get("location"), provider.user);
    assert.equal(callback.searchParams.get("iss"), metadata.issuer);
    const forged = new URL(callback.href);
    forged.searchParams.set("iss", "https://attacker.example");
    assert.equal((await get("/callback" + forged.search, cookie)).status, 400);
    const genuine = await get("/callback" + callback.search, cookie);
    assert.equal(genuine.status, 302);
    assert.equal(genuine.headers.get("location"), "/home");
  });
});

// Answers the provider's userinfo requests with `answer`, passing every other
// request through, for one test.
function onUserinfo(t, answer) {
  const realFetch = globalThis.fetch;
  t.mock.method(globalThis, "fetch", (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin + url.pathname === metadata.userinfo_endpoint) {
      return answer(init);
    }
    return realFetch(input, init);
  });
}

describe("sign-in, continued", () => {
  test("keeps the last ten sign-ins a browser starts, refusing the callback of an older one", async () => {
    const first = await get("/login");
    const cookie = sessionCookie(first);
    const authorizations = [first.headers.get("location")];
    for (let i = 0; i < 10; i += 1) {
      const response = await get("/login", cookie);
      assert.equal(response.status, 302);
      authorizations.push(response.headers.get("location"));
    }
    const oldest = await atProvider(authorizations[0], provider.user);
    const oldestSurviving = await atProvider(authorizations[1], provider.user);
    assert.equal((await get("/callback" + oldest.search, cookie)).status, 400);
    const response = await get("/callback" + oldestSurviving.search, cookie);
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("location"), "/home");
  });

  test("does not redeem a callback that carries an error beside its code", async () => {
    const login = await get("/login");
    const cookie = sessionCookie(login);
    const callback = await atProvider(login.headers.get("location"), provider.user);
    const withError = new URL(callback.href);
    withError.searchParams.set("error", "access_denied");
    const response = await get("/callback" + withError.search, cookie);
    assert.equal(response.status, 400);
    assert.ok(startedNoSession(response, cookie));
    assert.equal((await get("/home", cookie)).status, 302);
  });

  test("forgets a sign-in the provider answered with an error, so its state cannot be used again", async () => {
    const login = await get("/login");
    const cookie = sessionCookie(login);
    const callback = await atProvider(login.headers.get("location"), provider.user);
    const denied = new URLSearchParams({
      error: "access_denied",
      state: callback.searchParams.get("state"),
      iss: callback.searchParams.get("iss"),
    });
    assert.equal((await get("/callback?" + denied, cookie)).status, 400);
    assert.equal((await get("/callback" + callback.search, cookie)).status, 400);
  });

  test("refuses a sign-in whose userinfo names no subject", async (t) => {
    const login = await get("/login");
    const cookie = sessionCookie(login);
    const callback = await atProvider(login.headers.get("location"), provider.user);
    onUserinfo(t, async () => Response.json({ preferred_username: "alice" }));
    const response = await get("/callback" + callback.search, cookie);
    assert.equal(response.status, 400);
    assert.ok(startedNoSession(response, cookie));
    assert.equal((await get("/home", cookie)).status, 302);
  });

  test("gives up on a userinfo endpoint that does not answer, with the fixed error", async (t) => {
    const logged = t.mock.method(console, "error", () => {});
    const login = await get("/login");
    const cookie = sessionCookie(login);
    const callback = await atProvider(login.headers.get("location"), provider.user);
    let timesOut = false;
    onUserinfo(t, (init) => new Promise((resolve, reject) => {
      if (!init || !init.signal) {
        reject(new Error("a request with no timeout would wait here forever"));
        return;
      }
      init.signal.addEventListener("abort", () => {
        timesOut = true;
        reject(init.signal.reason);
      });
    }));
    const started = Date.now();
    const response = await get("/callback" + callback.search, cookie);
    assert.ok(timesOut, "the userinfo request carries no timeout");
    assert.equal(response.status, 500);
    assert.equal(await response.text(), "Something went wrong.");
    assert.ok(Date.now() - started < 15000);
    assert.equal(logged.mock.callCount(), 1);
  });
});

describe("sessions", () => {
  test("drops the sessions of sign-ins that were started and never finished once their lifetime passes", async () => {
    const remaining = await withApp({ SESSION_TTL_SECONDS: String(SHORT_SESSION_TTL_SECONDS) }, async (instance, app) => {
      const store = app.locals.sessionStore;
      const responses = await Promise.all(
        Array.from({ length: 50 }, () => fetch(instance.url + "/login", { redirect: "manual" }))
      );
      for (const response of responses) {
        assert.equal(response.status, 302);
        assert.match(response.headers.get("set-cookie"), /;\s*Expires=/i);
      }
      assert.equal(heldSessions(store), 50);
      const deadline = Date.now() + (SHORT_SESSION_TTL_SECONDS * 3 + 2) * 1000;
      while (heldSessions(store) > 0 && Date.now() < deadline) {
        await wait(250);
      }
      return heldSessions(store);
    });
    assert.equal(remaining, 0);
  });

  test("keeps a session that only waits for a sign-in for ten minutes, and a signed-in one for the session lifetime", async () => {
    const store = appStore();
    const pending = await storedSession(store, sessionCookie(await get("/login")));
    assert.equal(pending.cookie.originalMaxAge, 10 * 60 * 1000);
    const result = await signIn("/home");
    const signedIn = await storedSession(store, result.cookie);
    assert.equal(signedIn.cookie.originalMaxAge, 8 * 60 * 60 * 1000);
  });

  test("marks the session cookie Secure when the app is served over https, behind a proxy it trusts", async () => {
    await withApp({ AUTH_REDIRECT_URI: "https://app.example.test/callback", TRUST_PROXY: "loopback" }, async (instance) => {
      const [proxied, direct] = await Promise.all([
        fetch(instance.url + "/login", { redirect: "manual", headers: { "x-forwarded-proto": "https" } }),
        fetch(instance.url + "/login", { redirect: "manual" }),
      ]);
      assert.equal(proxied.status, 302);
      assert.match(proxied.headers.get("set-cookie"), /;\s*Secure/i);
      assert.equal(direct.headers.get("set-cookie"), null);
    });
  });

  test("refuses to start without a session secret, or with the example's", async () => {
    await assert.rejects(withApp({ SESSION_SECRET: "" }, () => {}), /Set SESSION_SECRET/);
    await assert.rejects(
      withApp({ SESSION_SECRET: "replace-with-a-long-random-value" }, () => {}),
      /not the one in \.env\.example/
    );
  });

  test("answers an unexpected error with a fixed message, without its details", async (t) => {
    const logged = t.mock.method(console, "error", () => {});
    const response = await withApp({ AUTH_ISSUER: "http://127.0.0.1:1" }, (instance) =>
      fetch(instance.url + "/login", { redirect: "manual" })
    );
    assert.equal(response.status, 500);
    assert.equal(await response.text(), "Something went wrong.");
    assert.equal(logged.mock.callCount(), 1);
  });
});

describe("protected resource", () => {
  test("serves the protected resource to the provider's access tokens for this API, naming a user's or a machine client's", async () => {
    const [user, machine] = await Promise.all([userTokens(), machineToken(provider.machine)]);
    const subject = jwtParts(user.access_token).claims.sub;
    if (provider.local) {
      assert.equal(subject, provider.user.id);
    }
    const results = await Promise.all([user, machine].map(async (token) => {
      assert.equal(token.token_type, "Bearer");
      return json(await getProtected("Bearer " + token.access_token));
    }));
    assert.deepEqual(results, [
      { status: 200, body: { message: "Protected resource accessed", accessedBy: subject } },
      { status: 200, body: { message: "Protected resource accessed", accessedBy: provider.machine.id } },
    ]);
  });

  test("names the user who signed in", async (t) => {
    if (!provider.otherUser) {
      t.skip("the provider in use has one test user");
      return;
    }
    const tokens = await userTokens(provider.otherUser);
    assert.equal((await json(await getProtected("Bearer " + tokens.access_token))).body.accessedBy, provider.otherUser.id);
  });

  test("serves a step-1 client, registered at the provider with its old redirect URI, the access token it gets there and not its refresh token", async (t) => {
    if (!provider.stepOneClient) {
      t.skip("the provider in use registers no step-1 client");
      return;
    }
    const client = provider.stepOneClient;
    const verifier = crypto.randomBytes(32).toString("base64url");
    const url = new URL(metadata.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: client.id,
      redirect_uri: client.redirectUri,
      scope: "read write",
      state: "step-one-state",
      code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    const callback = await atProvider(url.href, provider.user);
    assert.ok(callback instanceof URL, "the provider did not redirect to the callback");
    assert.equal(callback.origin + callback.pathname, client.redirectUri);
    assert.equal(callback.searchParams.get("state"), "step-one-state");
    const tokens = await tokenRequest(client, {
      grant_type: "authorization_code",
      code: callback.searchParams.get("code"),
      redirect_uri: client.redirectUri,
      code_verifier: verifier,
    });
    assert.equal(tokens.scope, "read write");
    assert.deepEqual(await json(await getProtected("Bearer " + tokens.access_token)), {
      status: 200,
      body: { message: "Protected resource accessed", accessedBy: provider.user.id },
    });
    assert.ok(tokens.refresh_token);
    const refreshAsAccess = await getProtected("Bearer " + tokens.refresh_token);
    assert.equal(refreshAsAccess.status, 401);
    assert.match(refreshAsAccess.headers.get("www-authenticate"), /^Bearer\b/);
  });

  test("refuses the protected resource without a token", async () => {
    const response = await getProtected();
    assert.equal(response.status, 401);
    assert.match(response.headers.get("www-authenticate"), /^Bearer\b/);
  });

  test("refuses a token the provider issued for another audience", async () => {
    const token = await machineToken(provider.otherAudience);
    const jwt = jwtParts(token.access_token);
    assert.equal(jwt.header.typ.toLowerCase(), "at+jwt");
    assert.equal(jwt.claims.iss, metadata.issuer);
    assert.ok([].concat(jwt.claims.aud).length > 0);
    assert.ok(![].concat(jwt.claims.aud).includes(process.env.AUTH_AUDIENCE));
    const response = await getProtected("Bearer " + token.access_token);
    assert.equal(response.status, 401);
    assert.match(response.headers.get("www-authenticate"), /error="invalid_token"/);
  });

  test("refuses an ID token, and a token that is not one, as an access token", async () => {
    const tokens = await userTokens();
    assert.ok(tokens.id_token);
    const responses = await Promise.all([
      getProtected("Bearer " + tokens.id_token),
      getProtected("Bearer not-a-token"),
    ]);
    assert.deepEqual(responses.map((response) => response.status), [401, 401]);
  });

  test("refuses an access token once it expires", async (t) => {
    const tokens = await userTokens();
    if (tokens.expires_in > LONGEST_EXPIRY_WAIT_SECONDS) {
      t.skip(`access tokens live ${tokens.expires_in} s here; the test waits at most ${LONGEST_EXPIRY_WAIT_SECONDS} s`);
      return;
    }
    assert.equal((await getProtected("Bearer " + tokens.access_token)).status, 200);
    await wait(tokens.expires_in * 1000 + 1500);
    const response = await getProtected("Bearer " + tokens.access_token);
    assert.equal(response.status, 401);
    assert.match(response.headers.get("www-authenticate"), /error="invalid_token"/);
  });
});

describe("sign-out", () => {
  test("ends the app session, then sends the browser to the provider's end-session endpoint when it advertises one", async () => {
    const { cookie } = await signIn("/home");
    const response = await fetch(baseUrl + "/logout", { method: "POST", redirect: "manual", headers: { cookie } });
    assert.equal(response.status, 302);
    assert.match(response.headers.get("set-cookie"), /^connect\.sid=;.*Expires=Thu, 01 Jan 1970/);
    const location = new URL(response.headers.get("location"), baseUrl);
    if (metadata.end_session_endpoint) {
      assert.equal(location.origin + location.pathname, metadata.end_session_endpoint);
      assert.equal(location.searchParams.get("client_id"), process.env.AUTH_CLIENT_ID);
      assert.ok(location.searchParams.get("id_token_hint"));
    } else {
      assert.equal(location.href, baseUrl + "/public");
    }
    const home = await get("/home", cookie);
    assert.equal(home.status, 302);
    assert.equal(home.headers.get("location"), "/login?redirect=%2Fhome");
  });

  test("does not sign out on a GET, so a link or an image cannot sign a user out", async () => {
    const { cookie } = await signIn("/home");
    assert.equal((await get("/logout", cookie)).status, 404);
    assert.equal((await get("/home", cookie)).status, 200);
  });
});
