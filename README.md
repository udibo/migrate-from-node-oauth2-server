# Migrate from @node-oauth/oauth2-server to @udibo/oauth2

This repository takes the authorization code provider from
[`node-oauth/node-oauth2-server-examples`](https://github.com/node-oauth/node-oauth2-server-examples),
which runs [`@node-oauth/oauth2-server`](https://github.com/node-oauth/node-oauth2-server)
5.x through
[`@node-oauth/express-oauth-server`](https://github.com/node-oauth/express-oauth-server)
4.x, and moves it to [`@udibo/oauth2`](https://github.com/udibo/oauth2) and
then to Udibo's hosted identity service, one tagged step at a time. Each step
is a commit range you can read on its own; compare two tags to see exactly what
that step changes.

| Tag | What the app runs on |
| --- | --- |
| `step-0-upstream` | The upstream example, fixed only as far as it needs to run |
| `step-1-udibo-package` | `@udibo/oauth2` as its own authorization and resource server _(not yet published)_ |
| `step-2-udibo-idp` | Udibo's hosted identity service _(not yet published)_ |
| `step-3-user-import` | Users imported into Udibo, clients re-registered _(not yet published)_ |

## Step 0: the upstream example

The first commit copies the provider verbatim; [UPSTREAM.md](UPSTREAM.md)
records its source and license. The provider is an authorization server and a
resource server in one Express app, with an in-memory store. As published, it
starts, but its authorization page fails to render. The commits after it change
only what was needed, and each commit message lists its changes:

- **Dependencies:** unchanged. `npm ci` installs upstream's lockfile:
  `@node-oauth/express-oauth-server` 4.1.3 with `@node-oauth/oauth2-server`
  5.2.0, and Express 4.21.2.
- **Authorization page:** `GET /oauth/authorize` renders a view the provider
  does not include. Upstream's client application carries that page and posts
  it to the provider; step 0 copies it into `views/`, posting to this server.
- **Tests:** the app is exported, and listens on `PORT` only when run directly.
  The token and code lifetimes can be shortened from the environment, which
  the tests use.
- **Seed:** `seed.js` holds synthetic clients and users, loaded into the
  in-memory store at startup. Upstream read one client and one user from
  environment variables.
- **Behaviour tests** for every flow the provider serves, which every later
  step keeps passing.

Upstream's client application (`authorization-code/client`) is not included.
It is a separate app that collects the user's password on its own page and
posts it to the provider's `/oauth/authorize`, the same form the provider's
page now renders, so the provider can be exercised without it. The tests drive
the provider over HTTP instead.

### What step 0 keeps from upstream

These are the upstream example's behaviours, kept because the migration
changes them:

- **Passwords and client secrets are stored and compared as plain text.**
- **Everything lives in memory.** Codes and tokens are lost when the process
  stops, and the app cannot run as more than one process.
- **Sign-in and consent are one form.** The user types their password on every
  authorization; there is no sign-in session. The form carries no CSRF token.
- **PKCE does not work.** `@node-oauth/oauth2-server` supports it, but the
  example's model does not store the `code_challenge`. A code issued with a
  challenge can be exchanged without a verifier, and a client that sends the
  matching `code_verifier` is refused with `invalid_grant`.
- **An authorization request without `scope` fails** with a 503
  `server_error`, whose description is the model's internal `TypeError`
  message. Requests that name `read`, `write` or both work.
- **Refusals do not return to the client.** A denial answers 403 with
  `{"error":"Access denied"}`, and a wrong password 401. Other authorization
  errors answer with a JSON body and an error status (400 for most), as
  `express-oauth-server` renders them, rather than redirecting to the client.
- **The authorization page shows the `client_id` it is given** before the
  client is checked; the check happens when the form is posted.
- **CORS allows any origin on every route**, including the token endpoint,
  because upstream's client exchanges the code from the browser.
- **A refresh token cannot be revoked.** It works once: the refresh deletes the
  access token issued with it, and a second refresh is refused only because
  that access token is already gone. A refresh that asks for more scope than
  the grant is refused with `invalid_scope`, and spends the refresh token all
  the same. There is no revocation endpoint.
- **`/protected` checks no scope.** Any valid access token reads it.
- **The upstream lockfile carries known advisories.** `npm audit` reports 8
  vulnerable packages (1 critical, 5 high, 2 moderate), checked 2026-11-05:

  | Package | Severity | Advisories |
  | --- | --- | --- |
  | `proxy-addr` | critical | GHSA-jqcg-44mw-7w3h |
  | `body-parser` | high | GHSA-v422-hmwv-36x6, GHSA-27r3-jxmh-p828; also depends on a vulnerable `qs` |
  | `express` | high | none of its own; depends on vulnerable `body-parser`, `path-to-regexp` and `qs` |
  | `path-to-regexp` | high | GHSA-37ch-88jc-xwx2 |
  | `minimatch` | high | GHSA-3ppc-4f35-3m26, GHSA-7r86-cg39-jmmj, GHSA-23c5-xmqv-rm74 |
  | `brace-expansion` | high | GHSA-f886-m6hf-6m8v, GHSA-3jxr-9vmj-r5cp, GHSA-mh99-v99m-4gvg, GHSA-rgw5-rvv9-x895, GHSA-q2hr-2g5m-vwhr, GHSA-qhr7-859c-m2p7, GHSA-6j4f-fj2g-mc7p |
  | `@node-oauth/oauth2-server` | moderate | GHSA-jhm7-29pj-4xvf (PKCE `code_verifier` format not enforced, versions through 5.2.1) |
  | `qs` | moderate | GHSA-w7fw-mjwx-w883, GHSA-6rw7-vpxm-498p, GHSA-q8mj-m7cp-5q26, GHSA-4mjr-xmp4-gh2g, GHSA-6pq8-jhm2-2vcw |

  `body-parser` and `express` are the example's own dependencies, and
  `@node-oauth/oauth2-server` comes with `@node-oauth/express-oauth-server`.
  `proxy-addr`, `path-to-regexp` and `qs` come in through `express` (`qs`
  through `body-parser` too), and `minimatch` and `brace-expansion` through
  `ejs`. The PKCE advisory concerns a code issued with a challenge, which this
  model never stores (above).

Step 0 also adds a weakness of its own: the seeded client secrets and user
passwords are fixed in `seed.js`, so anyone who has this repository can use
them.

Do not deploy step 0.

## Run it

Requirements: Node.js 22 or later.

```sh
npm ci
npm start          # http://localhost:8080
```

Set `PORT` to listen elsewhere, in the environment or a `.env` file.

The seed has two clients and two users:

| Client | Secret | Redirect URI |
| --- | --- | --- |
| `example-client` | `example-secret` | `http://localhost:3000/callback` |
| `other-client` | `other-secret` | `http://localhost:3002/callback` |

| User | Password |
| --- | --- |
| `alice` | `alice-password` |
| `bob` | `bob-password` |

Open
`http://localhost:8080/oauth/authorize?response_type=code&client_id=example-client&redirect_uri=http://localhost:3000/callback&scope=read%20write&state=xyz`,
sign in as `alice` / `alice-password`, and allow access. The browser lands on
the callback URL with a `code`; nothing needs to listen there. Exchange the
code within five minutes:

```sh
curl -u example-client:example-secret \
  -d grant_type=authorization_code -d code=<code> \
  -d redirect_uri=http://localhost:3000/callback \
  http://localhost:8080/oauth/token
```

Then call `GET /protected` with `Authorization: Bearer <access_token>`.
Exchange the refresh token with
`grant_type=refresh_token&refresh_token=<refresh_token>` and the same client
credentials. `GET /public` needs no token.

`ACCESS_TOKEN_LIFETIME`, `REFRESH_TOKEN_LIFETIME` and
`AUTHORIZATION_CODE_LIFETIME` (seconds) default to one hour, two weeks and five
minutes.

## Test

```sh
npm test
```

The behaviour tests (`node:test`) start the app on a port the system picks and
set every lifetime to three seconds, so one test can wait them out. They need
no database or network service.

## Tested with

| Step | Node.js | Last run |
| --- | --- | --- |
| `step-0-upstream` | 22, 24 and 26 (local) | 2026-11-05 |

## The upstream example's README

The README of upstream's `authorization-code` directory, as published, with
headings demoted to fit this page. It describes the provider and the client
application together, and its `.env` values are upstream's; this repository
uses the seed above instead.

### Authorization Code Grant Example

> [!CAUTION]
> Do not use this example in production 1:1. It is meant for educational purposes and
> needs to be adapted to your specific use case. It is a minimal example that does not
> include all necessary security measures.

#### Architecture

The authorization code workflow is described in
[RFC 6749, section 4.1](https://datatracker.ietf.org/doc/html/rfc6749.html#section-4.1):

```
+----------+
| Resource |
|   Owner  |
|          |
+----------+
     ^
     |
    (B)
+----|-----+          Client Identifier      +---------------+
|         -+----(A)-- & Redirection URI ---->|               |
|  User-   |                                 | Authorization |
|  Agent  -+----(B)-- User authenticates --->|     Server    |
|          |                                 |               |
|         -+----(C)-- Authorization Code ---<|               |
+-|----|---+                                 +---------------+
  |    |                                         ^      v
 (A)  (C)                                        |      |
  |    |                                         |      |
  ^    v                                         |      |
+---------+                                      |      |
|         |>---(D)-- Authorization Code ---------'      |
|  Client |          & Redirection URI                  |
|         |                                             |
|         |<---(E)----- Access Token -------------------'
+---------+       (w/ Optional Refresh Token)
```

##### Provider dependencies

- @node-oauth/express-oauth-server (uses @node-oauth/oauth2-server)
- express
- body-parser
- cors

##### Client dependencies

- express
- ejs

#### Installation and usage

1. Install dependencies in both provider and client directories:

```shell
cd provider && npm install
cd ../client && npm install
```

2. Create a `.env` file in the authorization-code/provider directory:

```
CLIENT_ID=testclient
CLIENT_SECRET=testsecret
REDIRECT_URI=http://localhost:3000/callback
USER_ID=user1
OAUTH_USERNAME=demo
OAUTH_PASSWORD=demo
```

3. Create a `.env` file in the authorization-code/client directory:

```
AUTH_SERVER=http://localhost:8080
CLIENT_ID=testclient
CLIENT_SECRET=testsecret
REDIRECT_URI=http://localhost:3000/callback
```

4. Start the provider (authorization server + resource server):

```shell
cd provider && npm start
```

5. Start the client application:

```shell
cd client && npm start
```

6. Visit http://localhost:3000 to start the authorization code flow.

#### About This Example

This example demonstrates a clear separation between the OAuth2 provider (authorization server + resource server) 
and the client application. 
Unlike other examples that might combine both roles in a single application, this example shows:

- **Provider** (port 8080): Acts as both authorization server and resource server
- **Client** (port 3000): A separate web application that consumes OAuth2 services

This separation makes it easier to understand what the `@node-oauth/oauth2-server` library supports and what it doesn't.

#### Flow

1. User visits the client application at http://localhost:3000
2. User clicks "Login" to start the authorization flow
3. User is redirected to the provider's authorization page
4. User enters credentials and grants authorization
5. User is redirected back to the client with an authorization code
6. Client exchanges the code for an access token
7. Client can now access protected resources using the access token
