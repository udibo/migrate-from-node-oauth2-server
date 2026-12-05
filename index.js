require("dotenv").config();
const crypto = require("crypto");
const path = require("path");
const bodyParser = require("body-parser");
const cors = require("cors");
const ejs = require("ejs");
const express = require("express");
const session = require("express-session");
const MemoryStore = require("memorystore")(session);
const { ExpressAuthorizationServer } = require("@udibo/oauth2/express/authorization-server");
const { ExpressResourceServer } = require("@udibo/oauth2/express/resource-server");
const grants = require("@udibo/oauth2/server/authorization");
const {
  AuthorizationCodeService,
  ClientService,
  TokenStore,
  UserService,
  tokenGenerator,
  tokenPolicy,
} = require("./model");
const DB = require("./db");
const seed = require("./seed");

const db = new DB();
const app = express();

function lifetime(variable, fallback) {
  const seconds = Number(process.env[variable]);
  return seconds > 0 ? seconds : fallback;
}

const issuer = process.env.ISSUER || `http://localhost:${process.env.PORT || 8080}`;
const clientService = new ClientService(db);
const userService = new UserService(db);
const tokenService = new TokenStore(db);
const authorizationCodeService = new AuthorizationCodeService(db, {
  lifetime: lifetime("AUTHORIZATION_CODE_LIFETIME", 5 * 60),
});
const services = {
  clientService,
  tokenService,
  authorizationCodeService,
  tokenPolicy: tokenPolicy({
    accessTokenLifetime: lifetime("ACCESS_TOKEN_LIFETIME", 60 * 60),
    refreshTokenLifetime: lifetime("REFRESH_TOKEN_LIFETIME", 60 * 60 * 24 * 14),
  }),
  tokenGenerator: tokenGenerator(),
};

const oauth = new ExpressAuthorizationServer({
  resolve: () => ({
    services,
    issuer,
    authorizationEndpoint: issuer + "/oauth/authorize",
    tokenEndpoint: issuer + "/oauth/token",
    revocationEndpoint: issuer + "/oauth/revoke",
    introspectionEndpoint: issuer + "/oauth/introspect",
  }),
  canIntrospectToken: (client, token) =>
    client.confidential === true && client.id === token.client.id,
  grants: {
    authorizationCode: new grants.AuthorizationCodeGrant({ allowRefreshToken: true }),
    refreshToken: new grants.RefreshTokenGrant(),
  },
});

const resource = new ExpressResourceServer({
  resolve: () => ({ services: { tokenService } }),
});

for (const client of seed.clients) {
  db.saveClient(client);
}

for (const user of seed.users) {
  db.saveUser(user);
}

app.use(cors());

const signInLifetime = lifetime("SIGN_IN_LIFETIME", 10 * 60);

app.use(session({
  secret: process.env.SESSION_SECRET || "development-only-secret",
  resave: false,
  saveUninitialized: false,
  store: new MemoryStore({ checkPeriod: 60 * 1000 }),
  cookie: { httpOnly: true, sameSite: "lax", maxAge: signInLifetime * 1000 },
}));

// Read the request the way the authorization server does, so the page names
// the client and scope it will grant, not a value Express's query parser chose.
function authorizationRequest(req) {
  return new URL(req.originalUrl, issuer).searchParams;
}

function renderAuthorizePage(req) {
  const params = authorizationRequest(req);
  const request = { id: crypto.randomUUID(), returnTo: req.originalUrl };
  req.session.authorization = request;
  return ejs.renderFile(path.join(__dirname, "views", "authorize.ejs"), {
    client: { id: params.get("client_id") },
    requestedScope: params.get("scope") || "read",
    consent: request.id,
  }).then((html) => new Response(html, {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
  }));
}

async function authenticateUser(req) {
  const decided = req.session.authorization;
  if (decided && decided.decision && decided.returnTo === req.originalUrl) {
    delete req.session.authorization;
    if (decided.decision !== "allow") {
      return null;
    }
    const user = await userService.get(decided.userId);
    return user
      ? {
          user,
          reauthenticated: true,
          authenticationContext: { auth_time: decided.authTime, amr: ["pwd"] },
        }
      : null;
  }
  return renderAuthorizePage(req);
}

app.post(
  "/oauth/authorize",
  bodyParser.urlencoded({ extended: false }),
  function (req, res, next) {
    const pending = req.session.authorization;
    if (!pending || pending.decision || pending.id !== req.body.consent) {
      return res.status(400).json({ error: "This authorization request has expired" });
    }

    if (req.body.allow !== "true") {
      pending.decision = "deny";
      return res.redirect(303, pending.returnTo);
    }

    userService.getAuthenticated(req.body.username, req.body.password).then((user) => {
      if (!user) {
        return res.status(401).json({ error: "Invalid credentials" });
      }

      req.session.regenerate((error) => {
        if (error) {
          return next(error);
        }
        req.session.authorization = {
          ...pending,
          decision: "allow",
          userId: user.id,
          authTime: Math.floor(Date.now() / 1000),
        };
        res.redirect(303, pending.returnTo);
      });
    }, next);
  }
);

app.use("/oauth", oauth.routes({
  authenticateUser,
  handleConsent: async () => ({ approved: true }),
}));

app.get("/.well-known/oauth-authorization-server", oauth.metadataHandler());

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: false }));

app.get("/protected", resource.protect(), function (req, res) {
  const { user } = resource.getContext(res);
  res.json({
    message: "Protected resource accessed",
    accessedBy: user ? user.id : "unknown",
  });
});

app.get("/public", function (req, res) {
  res.json({ message: "This is a public resource" });
});

app.use(function (err, req, res, next) {
  res.status(err.status || 500);
  res.json({ error: err.status ? err.message : "Internal server error" });
});

if (require.main === module) {
  const server = app.listen(process.env.PORT || 8080, function () {
    console.debug(
      `[Provider]: listens to http://localhost:${server.address().port}`
    );
  });
}

module.exports = app;
