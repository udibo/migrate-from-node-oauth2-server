/**
 * Step 4's password check: the endpoint Udibo calls when a user imported with
 * `remotePassword` signs in for the first time. It answers for the step-1
 * users in seed.js, which keeps every password until the migration's end date.
 *
 *   npm run password-check -- [--from=<module>]
 *
 * `--from` names the module that holds the users (`seed.js` by default); it
 * must export `{ users: [{ id, password }] }`. Reads PASSWORD_MIGRATION_SECRET
 * (the `pmsec_` signing secret Udibo shows once when the source is created).
 * Serves HTTPS when PASSWORD_CHECK_TLS_CERT and PASSWORD_CHECK_TLS_KEY name PEM
 * files, plain HTTP otherwise, for a TLS-terminating proxy in front of it.
 * Listens on PASSWORD_CHECK_HOST (127.0.0.1) and PASSWORD_CHECK_PORT (3001),
 * and answers POST /password-check only. It never logs a request body.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");

const PATH = "/password-check";
const SECRET_PREFIX = "pmsec_";
const TIMESTAMP_TOLERANCE_SECONDS = 5 * 60;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_FAILURES = 10;
const FAILURE_WINDOW_MS = 15 * 60 * 1000;
const DEFAULT_SOURCE = path.join(__dirname, "seed.js");
const USAGE = "Usage: npm run password-check -- [--from=<module>]";

function signingKey(secret) {
  if (typeof secret !== "string" || !secret.startsWith(SECRET_PREFIX)) {
    return null;
  }
  const key = Buffer.from(secret.slice(SECRET_PREFIX.length), "base64url");
  return key.byteLength === 32 ? key : null;
}

/**
 * Checks a request's `udibo-migration-*` headers against `secret` and returns
 * the parsed body, or null when the signature, timestamp or id does not hold.
 * `now` is Unix milliseconds.
 */
function verifyMigrationRequest(body, headers, secret, now) {
  const id = headers.get("udibo-migration-id");
  const timestamp = Number(headers.get("udibo-migration-timestamp"));
  const header = headers.get("udibo-migration-signature");
  if (!id || !header || !Number.isInteger(timestamp)) {
    return null;
  }
  if (Math.abs(now / 1000 - timestamp) > TIMESTAMP_TOLERANCE_SECONDS) {
    return null;
  }

  const key = signingKey(secret);
  if (key === null) {
    return null;
  }
  const mac = crypto.createHmac("sha256", key).update(`${id}.${timestamp}.${body}`).digest("base64url");
  const expected = Buffer.from(`v1,${mac}`);
  const signed = header.split(" ").some((entry) => {
    const candidate = Buffer.from(entry);
    return candidate.byteLength === expected.byteLength && crypto.timingSafeEqual(candidate, expected);
  });
  if (!signed) {
    return null;
  }

  let message;
  try {
    message = JSON.parse(body);
  } catch {
    return null;
  }
  return message !== null && typeof message === "object" && message.id === id ? message : null;
}

/**
 * Answers one request from Udibo, following the endpoint contract in Udibo's
 * password migration guide: 401 for anything unsigned, the id for a test
 * call, and `match` with the subject only when `checkPassword(subject,
 * password)` resolves true.
 */
async function handleMigrationRequest(request, secret, checkPassword, now = Date.now()) {
  const body = await request.text();
  const message = verifyMigrationRequest(body, request.headers, secret, now);
  if (message === null) {
    return new Response(null, { status: 401 });
  }
  if (message.type === "ping") {
    return Response.json({ id: message.id });
  }
  if (message.type !== "password.verify" || typeof message.password !== "string") {
    return new Response(null, { status: 400 });
  }
  if (typeof message.subject !== "string") {
    return Response.json({ id: message.id, result: "no_match" });
  }

  const matched = await checkPassword(message.subject, message.password);
  return Response.json(matched
    ? { id: message.id, result: "match", subject: message.subject }
    : { id: message.id, result: "no_match" });
}

function digest(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

/**
 * Counts failed checks per subject in this process. After `maxFailures`
 * within `windowMs` the subject is refused until the window passes; a match
 * clears its count. `now` returns Unix milliseconds.
 */
function createFailureLimit({ maxFailures = MAX_FAILURES, windowMs = FAILURE_WINDOW_MS, now = Date.now } = {}) {
  const failures = new Map();

  function current(subject) {
    const entry = failures.get(subject);
    if (entry && now() - entry.since >= windowMs) {
      failures.delete(subject);
      return undefined;
    }
    return entry;
  }

  return {
    isLocked(subject) {
      const entry = current(subject);
      return entry !== undefined && entry.count >= maxFailures;
    },
    fail(subject) {
      const entry = current(subject);
      if (entry) {
        entry.count += 1;
      } else {
        failures.set(subject, { count: 1, since: now() });
      }
    },
    clear(subject) {
      failures.delete(subject);
    },
  };
}

/**
 * Returns the `checkPassword(subject, password)` the handler calls: it finds
 * the user whose `id` is `subject` in `users` and compares the password,
 * refusing a subject that `limit` has locked. Only failures for a subject
 * that names a user count.
 */
function createPasswordCheck(users, limit) {
  const byId = new Map(users.map((user) => [user.id, user]));
  const unknownPassword = digest(crypto.randomBytes(32).toString("hex"));

  return async function checkPassword(subject, password) {
    if (limit.isLocked(subject)) {
      return false;
    }
    const user = byId.get(subject);
    const stored = user === undefined ? unknownPassword : digest(user.password);
    const matched = crypto.timingSafeEqual(stored, digest(password)) && user !== undefined;
    if (matched) {
      limit.clear(subject);
    } else if (user !== undefined) {
      limit.fail(subject);
    }
    return matched;
  };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.byteLength;
      if (size > MAX_BODY_BYTES) {
        const error = new Error("Request body too large");
        error.status = 413;
        req.destroy();
        reject(error);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/**
 * Returns the Node request listener that serves `handleMigrationRequest` at
 * POST /password-check with `secret` and `checkPassword`.
 */
function createListener(secret, checkPassword) {
  return async (req, res) => {
    if (req.url.split("?")[0] !== PATH) {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== "POST") {
      res.writeHead(405, { allow: "POST" }).end();
      return;
    }

    try {
      const body = await readBody(req);
      const headers = new Headers();
      for (const [name, value] of Object.entries(req.headers)) {
        headers.set(name, Array.isArray(value) ? value.join(", ") : value);
      }
      const request = new Request(`http://local.invalid${PATH}`, { method: "POST", headers, body });
      const response = await handleMigrationRequest(request, secret, checkPassword);
      const text = await response.text();
      res.writeHead(response.status, text ? { "content-type": "application/json", "cache-control": "no-store" } : {});
      res.end(text);
    } catch (error) {
      if (error.status === 413) {
        res.writeHead(413, { connection: "close" }).end();
        return;
      }
      console.error(`Password check failed: ${error?.message}`);
      res.writeHead(500).end();
    }
  };
}

function loadUsers(from) {
  const { users } = require(from);
  if (!Array.isArray(users)) {
    throw new TypeError(`${from} exports no users array`);
  }
  return users;
}

/**
 * Builds the server from the environment and the users `from` names (seed.js
 * by default). Resolves with `{ server, close }` once it listens; `close`
 * stops it, once however often it is called.
 */
async function start(env, { from = DEFAULT_SOURCE } = {}) {
  const secret = env.PASSWORD_MIGRATION_SECRET;
  if (signingKey(secret) === null) {
    throw new Error("Set PASSWORD_MIGRATION_SECRET to the pmsec_ signing secret Udibo showed for the source.");
  }
  if (Boolean(env.PASSWORD_CHECK_TLS_CERT) !== Boolean(env.PASSWORD_CHECK_TLS_KEY)) {
    throw new Error("Set both PASSWORD_CHECK_TLS_CERT and PASSWORD_CHECK_TLS_KEY, or neither.");
  }

  const listener = createListener(secret, createPasswordCheck(loadUsers(from), createFailureLimit()));
  const server = env.PASSWORD_CHECK_TLS_CERT
    ? https.createServer({ cert: fs.readFileSync(env.PASSWORD_CHECK_TLS_CERT), key: fs.readFileSync(env.PASSWORD_CHECK_TLS_KEY) }, listener)
    : http.createServer(listener);
  const port = env.PASSWORD_CHECK_PORT === undefined ? 3001 : Number(env.PASSWORD_CHECK_PORT);
  const host = env.PASSWORD_CHECK_HOST || "127.0.0.1";

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, resolve);
  });

  let closing;
  return {
    server,
    close() {
      closing ??= new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections();
      });
      return closing;
    },
  };
}

function parseArguments(args) {
  let from = DEFAULT_SOURCE;
  for (const arg of args) {
    const fromMatch = /^--from=(.+)$/.exec(arg);
    if (!fromMatch) {
      throw new TypeError(USAGE);
    }
    from = path.resolve(fromMatch[1]);
  }
  return { from };
}

module.exports = {
  createFailureLimit,
  createListener,
  createPasswordCheck,
  handleMigrationRequest,
  parseArguments,
  start,
  verifyMigrationRequest,
  MAX_FAILURES,
  FAILURE_WINDOW_MS,
};

if (require.main === module) {
  (async () => {
    const running = await start(process.env, parseArguments(process.argv.slice(2)));
    const { address, port } = running.server.address();
    const scheme = running.server instanceof https.Server ? "https" : "http";
    console.error(`Password check listening on ${scheme}://${address}:${port}${PATH}`);
    for (const signal of ["SIGINT", "SIGTERM"]) {
      process.once(signal, () => running.close());
    }
  })().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
