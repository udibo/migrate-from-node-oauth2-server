/**
 * Step 4's password check, signed the way Udibo signs a migration request.
 * Needs no database or network service: the users come from seed.js.
 */

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const path = require("node:path");
const test = require("node:test");
const passwordCheck = require("../password-check");
const seed = require("../seed");

const SECRET = "pmsec_" + crypto.randomBytes(32).toString("base64url");
const OTHER_SECRET = "pmsec_" + crypto.randomBytes(32).toString("base64url");

function seededUsers() {
  return seed.users;
}

function signature(secret, id, timestamp, body) {
  const key = Buffer.from(secret.slice("pmsec_".length), "base64url");
  return "v1," + crypto.createHmac("sha256", key).update(id + "." + timestamp + "." + body).digest("base64url");
}

function signedHeaders(message, options) {
  const body = JSON.stringify(message);
  const timestamp = (options && options.timestamp) || Math.floor(Date.now() / 1000);
  const secrets = (options && options.secrets) || [SECRET];
  return {
    body: body,
    headers: {
      "content-type": "application/json",
      "udibo-migration-id": (options && options.headerId) || message.id,
      "udibo-migration-timestamp": String(timestamp),
      "udibo-migration-signature": secrets.map((secret) => {
        return signature(secret, (options && options.headerId) || message.id, timestamp, body);
      }).join(" ")
    }
  };
}

function verifyRequest(subject, password, login) {
  return { type: "password.verify", id: crypto.randomUUID(), password: password, subject: subject, login: login };
}

let server;
let url;
const output = [];
let alice;
let bob;

async function post(message, options) {
  const signed = signedHeaders(message, options);
  return fetch(url, { method: "POST", headers: signed.headers, body: signed.body });
}

test.before(async () => {
  const users = seededUsers();
  alice = users.find((user) => {
    return user.username === "alice";
  });
  bob = users.find((user) => {
    return user.username === "bob";
  });
  const listener = passwordCheck.createListener(SECRET, passwordCheck.createPasswordCheck(seed.users, passwordCheck.createFailureLimit()));
  server = require("node:http").createServer(listener);
  await new Promise((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  url = "http://127.0.0.1:" + server.address().port + "/password-check";
});

test.beforeEach((t) => {
  ["log", "info", "warn", "error"].forEach((level) => {
    t.mock.method(console, level, (...args) => {
      output.push(args.join(" "));
    });
  });
});

test.after(async () => {
  await new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections();
  });
  seededUsers().forEach((user) => {
    assert.equal(output.join("\n").includes(user.password), false, user.username + "'s password was logged");
  });
});

test("answers match with the subject for the right password of the account the subject names", async () => {
  const message = verifyRequest(alice.id, alice.password, alice.username);
  const response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id, result: "match", subject: alice.id });
});

test("answers no_match, without a subject, for a wrong password", async () => {
  const message = verifyRequest(bob.id, bob.password + "x", bob.username);
  const response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id, result: "no_match" });
});

test("checks the account the subject names, not the one the login names", async () => {
  const message = verifyRequest(alice.id, bob.password, bob.username);
  const response = await post(message);

  assert.deepEqual(await response.json(), { id: message.id, result: "no_match" });
});

test("answers no_match for a subject no user has, including a username or an object property name", async () => {
  for (const subject of [crypto.randomUUID(), "alice", "", "__proto__", "constructor"]) {
    const message = verifyRequest(subject, alice.password, alice.username);
    const response = await post(message);

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { id: message.id, result: "no_match" });
  }
});

test("answers the test call with its id", async () => {
  const message = { type: "ping", id: crypto.randomUUID() };
  const response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id });
});

test("accepts a request signed with the old and new secrets while a rotation overlaps", async () => {
  const message = verifyRequest(alice.id, alice.password, alice.username);
  const response = await post(message, { secrets: [OTHER_SECRET, SECRET] });

  assert.equal((await response.json()).result, "match");
});

test("refuses with 401, and checks no password, when the signature does not hold", async () => {
  const cases = [
    { name: "another secret", options: { secrets: [OTHER_SECRET] } },
    { name: "a timestamp over five minutes old", options: { timestamp: Math.floor(Date.now() / 1000) - 301 } },
    { name: "a timestamp over five minutes ahead", options: { timestamp: Math.floor(Date.now() / 1000) + 301 } },
    { name: "an id header that differs from the body", options: { headerId: crypto.randomUUID() } }
  ];
  for (const entry of cases) {
    const response = await post(verifyRequest(alice.id, alice.password, alice.username), entry.options);
    assert.equal(response.status, 401, entry.name);
    assert.equal(await response.text(), "", entry.name);
  }

  const unsigned = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(verifyRequest(alice.id, alice.password, alice.username)) });
  assert.equal(unsigned.status, 401);

  const signed = signedHeaders(verifyRequest(alice.id, alice.password, alice.username));
  const altered = await fetch(url, { method: "POST", headers: signed.headers, body: signed.body.replace(alice.password, bob.password) });
  assert.equal(altered.status, 401);
});

test("serves POST /password-check only, and refuses a body over 64 KiB", async () => {
  assert.equal((await fetch(url)).status, 405);
  assert.equal((await fetch(url.replace("/password-check", "/"), { method: "POST" })).status, 404);

  const large = verifyRequest(alice.id, "x".repeat(70 * 1024), alice.username);
  const response = await post(large).catch((error) => {
    return error;
  });
  assert.ok(response instanceof Error || response.status === 413, "a body over 64 KiB was read");
});

test("refuses a subject after ten failures in fifteen minutes, then lets it through once the window passes", async () => {
  let now = 0;
  const limit = passwordCheck.createFailureLimit({ now: () => now });
  const check = passwordCheck.createPasswordCheck(seed.users, limit);

  assert.equal(passwordCheck.MAX_FAILURES, 10);
  assert.equal(passwordCheck.FAILURE_WINDOW_MS, 15 * 60 * 1000);
  for (let attempt = 0; attempt < 9; attempt++) {
    assert.equal(await check(bob.id, "wrong"), false);
  }
  assert.equal(await check(bob.id, bob.password), true, "nine failures locked the subject");

  for (let attempt = 0; attempt < 10; attempt++) {
    assert.equal(await check(bob.id, "wrong"), false);
  }
  assert.equal(await check(bob.id, bob.password), false, "ten failures did not lock the subject");
  assert.equal(await check(alice.id, alice.password), true, "one subject's lock refused another");

  now = passwordCheck.FAILURE_WINDOW_MS;
  assert.equal(await check(bob.id, bob.password), true, "the lock outlived its window");
});

test("start refuses a signing secret that is not a pmsec_ secret of 32 bytes", async () => {
  for (const secret of [undefined, "whsec_" + crypto.randomBytes(32).toString("base64url"), "pmsec_" + crypto.randomBytes(16).toString("base64url")]) {
    await assert.rejects(passwordCheck.start({ PASSWORD_MIGRATION_SECRET: secret }), /PASSWORD_MIGRATION_SECRET/);
  }
});

test("reads the users from the module --from names, and refuses any other argument", () => {
  assert.deepEqual(passwordCheck.parseArguments(["--from=other-users.js"]), { from: path.resolve("other-users.js") });
  assert.deepEqual(passwordCheck.parseArguments([]), { from: path.join(__dirname, "..", "seed.js") });
  assert.throws(() => {
    passwordCheck.parseArguments(["--port=3001"]);
  }, /Usage: npm run password-check/);
});

test("start listens on the port it is given and stops with close", async () => {
  const running = await passwordCheck.start({ PASSWORD_MIGRATION_SECRET: SECRET, PASSWORD_CHECK_PORT: "0" });
  try {
    const address = running.server.address();
    const message = { type: "ping", id: crypto.randomUUID() };
    const signed = signedHeaders(message);
    const response = await fetch("http://127.0.0.1:" + address.port + "/password-check", { method: "POST", headers: signed.headers, body: signed.body });
    assert.deepEqual(await response.json(), { id: message.id });
  } finally {
    await running.close();
  }
});

test("survives a request target the URL parser refuses, and keeps answering", async () => {
  const net = require("node:net");
  const { port } = server.address();
  const answer = await new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1", () => {
      socket.end("POST //[ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
    let text = "";
    socket.on("data", (chunk) => {
      text += chunk;
    });
    socket.on("end", () => resolve(text));
    socket.on("error", reject);
  });
  assert.match(answer, /^HTTP\/1\.1 404 /);

  const message = { type: "ping", id: crypto.randomUUID() };
  const response = await post(message);
  assert.deepEqual(await response.json(), { id: message.id });
});

test("answers no_match to a check for someone who was not imported, which names no subject", async () => {
  const message = { type: "password.verify", id: crypto.randomUUID(), password: alice.password, identifier: alice.username };
  const response = await post(message);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id: message.id, result: "no_match" });
});

test("counts failures only for a subject that names a user", async () => {
  const counted = [];
  const limit = passwordCheck.createFailureLimit();
  const check = passwordCheck.createPasswordCheck(seed.users, {
    isLocked: limit.isLocked,
    clear: limit.clear,
    fail: (subject) => {
      counted.push(subject);
      limit.fail(subject);
    },
  });

  assert.equal(await check("user-nobody", "wrong"), false);
  assert.equal(await check(bob.id, "wrong"), false);
  assert.deepEqual(counted, [bob.id]);
});
