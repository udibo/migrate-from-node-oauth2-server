const path = require("path");
const cors = require("cors");
const ejs = require("ejs");
const express = require("express");
const session = require("express-session");
const MemoryStore = require("memorystore")(session);
const oauthClient = require("@udibo/oauth2/client");
const { ExpressResourceServer } = require("@udibo/oauth2/express/resource-server");
const { JwksTokenReader } = require("@udibo/oauth2/server/resource");

const MAX_PENDING_SIGN_INS = 10;
const PENDING_SIGN_IN_SECONDS = 10 * 60;
const DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60;
const STORE_CHECK_PERIOD_SECONDS = 60;
const USERINFO_TIMEOUT_MS = 5000;
const EXAMPLE_SESSION_SECRET = "replace-with-a-long-random-value";

function required(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Set ${name} (see .env.example)`);
  }
  return value;
}

function sessionSecret() {
  const value = required("SESSION_SECRET");
  if (value === EXAMPLE_SESSION_SECRET) {
    throw new Error("Set SESSION_SECRET to a long random value, not the one in .env.example");
  }
  return value;
}

function seconds(name, fallback) {
  const value = Number(process.env[name]);
  return value > 0 ? value : fallback;
}

// TRUST_PROXY takes what Express's "trust proxy" setting takes: true, a hop
// count, or addresses and names such as "loopback".
function trustProxy(value) {
  if (value === "true" || value === "false") {
    return value === "true";
  }
  return /^\d+$/.test(value) ? Number(value) : value;
}

// Return a path on this site, or nothing for a value that would leave it.
function localPath(value) {
  const placeholder = "http://local.invalid";
  if (typeof value !== "string" || !value) {
    return undefined;
  }
  let url;
  try {
    url = new URL(value, placeholder);
  } catch {
    return undefined;
  }
  // Dot segments can normalize to a protocol-relative path such as //host.
  if (url.origin !== placeholder || url.pathname.charAt(1) === "/") {
    return undefined;
  }
  return url.pathname + url.search;
}

// Pending sign-ins live in the browser's own session, so a callback is only
// accepted from the browser that started it.
function sessionAuthRequests(req) {
  const pending = () => req.session.authRequests || {};
  const has = (state) => Object.prototype.hasOwnProperty.call(pending(), state);

  return {
    get: (state) => (has(state) ? oauthClient.restoreAuthRequestRecord(pending()[state]) : null),
    set(state, record) {
      const records = (req.session.authRequests = pending());
      const states = Object.keys(records);
      for (const old of states.slice(0, Math.max(0, states.length - MAX_PENDING_SIGN_INS + 1))) {
        delete records[old];
      }
      records[state] = oauthClient.storedAuthRequestRecord(record);
    },
    take(state) {
      if (!has(state)) {
        return null;
      }
      const record = pending()[state];
      delete pending()[state];
      return oauthClient.restoreAuthRequestRecord(record);
    },
    delete(state) {
      if (has(state)) {
        delete pending()[state];
      }
    },
    clear() {
      delete req.session.authRequests;
    },
  };
}

function regenerate(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => (error ? reject(error) : resolve()));
  });
}

function destroy(req) {
  return new Promise((resolve, reject) => {
    req.session.destroy((error) => (error ? reject(error) : resolve()));
  });
}

const issuer = required("AUTH_ISSUER");
const postLogoutRedirectUri = process.env.AUTH_POST_LOGOUT_REDIRECT_URI;
const sessionTtlSeconds = seconds("SESSION_TTL_SECONDS", DEFAULT_SESSION_TTL_SECONDS);

// The app is served over https wherever its registered callback is.
const cookieOptions = {
  httpOnly: true,
  sameSite: "lax",
  secure: new URL(required("AUTH_REDIRECT_URI")).protocol === "https:",
};

// The identity provider signs users in; this app is one of its clients.
const client = new oauthClient.DirectClient({
  issuer,
  clientId: required("AUTH_CLIENT_ID"),
  clientSecret: required("AUTH_CLIENT_SECRET"),
  redirectUri: required("AUTH_REDIRECT_URI"),
  scope: process.env.AUTH_SCOPE || "openid profile",
});

// /protected accepts the provider's JWT access tokens issued for this API.
const tokenReader = new JwksTokenReader({
  issuer,
  audience: required("AUTH_AUDIENCE"),
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) => (claims.sub ? { id: claims.sub } : undefined),
});

const resource = new ExpressResourceServer({
  resolve: () => ({ services: { tokenService: tokenReader } }),
  realm: "migrate-from-node-oauth2-server",
});

class NoSubject extends Error {}

async function userInfo(accessToken) {
  const metadata = await client.discover();
  if (!metadata.userinfo_endpoint) {
    throw new Error("The identity provider advertises no userinfo_endpoint");
  }
  const response = await fetch(metadata.userinfo_endpoint, {
    headers: { authorization: `Bearer ${accessToken}` },
    signal: AbortSignal.timeout(USERINFO_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`userinfo answered ${response.status}`);
  }
  const claims = await response.json();
  if (typeof claims.sub !== "string" || !claims.sub) {
    throw new NoSubject("userinfo named no subject");
  }
  return claims;
}

function signInFailed(res) {
  return res.status(400).send("Sign-in did not complete. Start again from the sign-in page.");
}

const app = express();

if (process.env.TRUST_PROXY) {
  app.set("trust proxy", trustProxy(process.env.TRUST_PROXY));
}

// Sessions expire, and the store drops them once they have.
const sessionStore = new MemoryStore({
  checkPeriod: Math.min(sessionTtlSeconds, STORE_CHECK_PERIOD_SECONDS) * 1000,
});
app.locals.sessionStore = sessionStore;

app.use(session({
  secret: sessionSecret(),
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: sessionTtlSeconds * 1000, ...cookieOptions },
}));

// Start a sign-in at the identity provider, with PKCE and state.
app.get("/login", async (req, res, next) => {
  try {
    // A session that only waits for a sign-in lives as long as the sign-in may.
    if (!req.session.user) {
      req.session.cookie.maxAge = Math.min(PENDING_SIGN_IN_SECONDS, sessionTtlSeconds) * 1000;
    }
    const redirect = await client.login({
      returnTo: localPath(req.query.redirect) || "/home",
      authRequestStorage: sessionAuthRequests(req),
    });
    res.redirect(redirect.url);
  } catch (error) {
    next(error);
  }
});

async function completeSignIn(req) {
  const params = new URL(req.originalUrl, "http://local.invalid").searchParams;
  const code = params.get("code");
  const state = params.get("state");
  const authRequests = sessionAuthRequests(req);
  try {
    await client.verifyAuthorizationResponseIssuer(params);
    if (!code || !state || params.has("error")) {
      if (state) {
        authRequests.delete(state);
      }
      return undefined;
    }
    const result = await client.exchangeAuthorizationCode(code, state, {
      authRequestStorage: authRequests,
    });
    return { result, claims: await userInfo(result.tokens.accessToken.expose()) };
  } catch (error) {
    if (oauthClient.isOAuth2Error(error) || error instanceof NoSubject) {
      return undefined;
    }
    throw error;
  }
}

// Finish a sign-in the identity provider sent back.
app.get("/callback", async (req, res, next) => {
  try {
    const signedIn = await completeSignIn(req);
    if (!signedIn) {
      return signInFailed(res);
    }
    // Start a new session at sign-in so an earlier session id cannot be reused.
    await regenerate(req);
    req.session.user = {
      id: signedIn.claims.sub,
      username: signedIn.claims.preferred_username || signedIn.claims.sub,
    };
    req.session.idToken = signedIn.result.tokens.idToken?.expose();
    res.redirect(localPath(signedIn.result.returnTo) || "/home");
  } catch (error) {
    next(error);
  }
});

app.get("/home", async (req, res, next) => {
  if (!req.session.user) {
    return res.redirect("/login?redirect=" + encodeURIComponent("/home"));
  }
  try {
    res.send(await ejs.renderFile(path.join(__dirname, "views", "home.ejs"), {
      username: req.session.user.username,
    }));
  } catch (error) {
    next(error);
  }
});

// Sign out of this app, then of the identity provider when it says how.
app.post("/logout", async (req, res, next) => {
  const idToken = req.session.idToken;
  try {
    await destroy(req);
    res.clearCookie("connect.sid", cookieOptions);
    await client.discover();
    const endSession = client.endSessionEndpoint;
    if (!endSession) {
      return res.redirect("/public");
    }
    const url = new URL(endSession);
    url.searchParams.set("client_id", client.clientId);
    if (idToken) {
      url.searchParams.set("id_token_hint", idToken);
    }
    if (postLogoutRedirectUri) {
      url.searchParams.set("post_logout_redirect_uri", postLogoutRedirectUri);
    }
    res.redirect(url.href);
  } catch (error) {
    next(error);
  }
});

// The API stays open to any origin, as it was; it reads no cookie.
app.options(["/protected", "/public"], cors());

app.get("/protected", cors(), resource.protect(), (req, res) => {
  const { client: caller, user } = resource.getContext(res);
  res.json({
    message: "Protected resource accessed",
    accessedBy: user ? user.id : caller.id,
  });
});

app.get("/public", cors(), (req, res) => {
  res.json({ message: "This is a public resource" });
});

// Answer an unexpected error without its details.
app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) {
    return next(error);
  }
  return res.status(500).send("Something went wrong.");
});

module.exports = app;

if (require.main === module) {
  const server = app.listen(process.env.PORT || 8080, () => {
    console.debug(`Listening on http://127.0.0.1:${server.address().port}`);
  });
}
