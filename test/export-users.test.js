/**
 * The step-3 export of the step-1 users for Udibo's user import. Needs no
 * database or network service: the users come from seed.js, or from the
 * module `--from` names.
 */

const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, before, test } = require("node:test");
const { setTimeout: wait } = require("node:timers/promises");
const bcrypt = require("bcryptjs");
const exporter = require("../scripts/export-users");
const seed = require("../seed");

const SCRIPT = path.join(__dirname, "..", "scripts", "export-users.js");

let directory;

function readRecords(file) {
  return fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
}

function run(args) {
  return childProcess.spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8" });
}

function hasRecord(file) {
  try {
    return fs.readFileSync(file, "utf8").includes("\n");
  } catch (error) {
    if (error.code === "ENOENT") {
      return false;
    }
    throw error;
  }
}

// A users module with `count` synthetic users, for runs the seed is too small for.
function usersModule(count) {
  const file = path.join(directory, `users-${crypto.randomBytes(4).toString("hex")}.js`);
  const users = Array.from({ length: count }, (_, n) => ({
    username: `user-${n}`,
    password: crypto.randomBytes(12).toString("hex"),
  }));
  fs.writeFileSync(file, `module.exports = ${JSON.stringify({ users })};\n`);
  return file;
}

before(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), "export-users-"));
});

after(() => {
  fs.rmSync(directory, { recursive: true, force: true });
});

test("exports every seeded user, each with a bcrypt hash that verifies against their password", async () => {
  const file = path.join(directory, "every-user.ndjson");
  const result = run([file]);

  assert.equal(result.status, 0, result.stderr);
  const records = readRecords(file);
  assert.deepEqual(records.map((record) => record.username), seed.users.map((user) => user.username));

  for (const user of seed.users) {
    const record = records.find((candidate) => candidate.username === user.username);
    assert.deepEqual(Object.keys(record).sort(), ["legacyCredential", "username"]);
    assert.match(record.legacyCredential, /^\$2b\$12\$[./A-Za-z0-9]{53}$/);
    assert.equal(await bcrypt.compare(user.password, record.legacyCredential), true, `${user.username}'s hash does not verify`);
    assert.equal(await bcrypt.compare(user.password + "x", record.legacyCredential), false);
  }
});

test("writes no plain-text password to the file, stdout or stderr", () => {
  const file = path.join(directory, "no-plain-text.ndjson");
  const result = run([file, "--cost=10"]);

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
  const contents = fs.readFileSync(file, "utf8");
  for (const user of seed.users) {
    assert.equal(contents.includes(user.password), false, `${user.username}'s password is in the file`);
    assert.equal(result.stderr.includes(user.password), false, `${user.username}'s password is on stderr`);
  }
});

test("exports the users of the module --from names", () => {
  const from = usersModule(3);
  const file = path.join(directory, "from.ndjson");
  const result = run([file, "--cost=10", `--from=${from}`]);

  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(readRecords(file).map((record) => record.username), ["user-0", "user-1", "user-2"]);
});

test("creates the file readable and writable by its owner only (0600)", async () => {
  const file = path.join(directory, "mode.ndjson");
  await exporter.exportUsers(seed.users, file, { cost: 10 });

  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test("refuses to overwrite an existing file and leaves it as it was", async () => {
  const file = path.join(directory, "existing.ndjson");
  fs.writeFileSync(file, "keep me\n", { mode: 0o644 });

  await assert.rejects(exporter.exportUsers(seed.users, file, { cost: 10 }), { code: "EEXIST" });
  assert.equal(fs.readFileSync(file, "utf8"), "keep me\n");
  assert.equal(run([file, "--cost=10"]).status, 1);
  assert.equal(fs.readFileSync(file, "utf8"), "keep me\n");
});

test("refuses a partial file already in place, or a link there, and leaves its target as it was", async () => {
  const leftover = path.join(directory, "leftover.ndjson");
  fs.writeFileSync(`${leftover}.partial`, "an earlier run's records\n", { mode: 0o644 });
  await assert.rejects(exporter.exportUsers(seed.users, leftover, { cost: 10 }), { code: "EEXIST" });
  assert.equal(fs.readFileSync(`${leftover}.partial`, "utf8"), "an earlier run's records\n");
  assert.equal(fs.existsSync(leftover), false);

  const linked = path.join(directory, "linked.ndjson");
  const target = path.join(directory, "link-target.txt");
  fs.writeFileSync(target, "someone else's file\n", { mode: 0o644 });
  fs.symlinkSync(target, `${linked}.partial`);
  await assert.rejects(exporter.exportUsers(seed.users, linked, { cost: 10 }), { code: "EEXIST" });
  assert.equal(fs.readFileSync(target, "utf8"), "someone else's file\n");
  assert.equal(fs.statSync(target).mode & 0o777, 0o644);
  assert.equal(fs.existsSync(linked), false);
});

test("refuses an existing file before reading a single user", async () => {
  const file = path.join(directory, "existing-early.ndjson");
  fs.writeFileSync(file, "keep me\n");
  let read = false;
  function* users() {
    read = true;
    yield* seed.users;
  }

  await assert.rejects(exporter.exportUsers(users(), file, { cost: 10 }), { code: "EEXIST" });
  assert.equal(read, false);
  assert.equal(fs.existsSync(`${file}.partial`), false);
});

test("leaves a file that appears while the export runs as it was, and removes its own", async () => {
  const file = path.join(directory, "appeared.ndjson");
  function* users() {
    yield* seed.users;
    fs.writeFileSync(file, "written meanwhile\n");
  }

  await assert.rejects(exporter.exportUsers(users(), file, { cost: 10 }), { code: "EEXIST" });
  assert.equal(fs.readFileSync(file, "utf8"), "written meanwhile\n");
  assert.equal(fs.existsSync(`${file}.partial`), false);
});

test("says how many passwords are longer than the 72 bytes bcrypt reads, and names none", () => {
  const long = "p".repeat(80);
  const from = path.join(directory, "long-passwords.js");
  fs.writeFileSync(from, `module.exports = ${JSON.stringify({
    users: [{ username: "short", password: "short-password" }, { username: "long", password: long }],
  })};\n`);
  const result = run([path.join(directory, "long.ndjson"), "--cost=10", `--from=${from}`]);

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /1 of the passwords are longer than 72 bytes/);
  assert.equal(result.stderr.includes(long), false);
});

test("writes no plain-text password to stderr when the export fails", () => {
  const from = path.join(directory, "bad-password.js");
  fs.writeFileSync(from, `module.exports = ${JSON.stringify({
    users: [{ username: "first", password: "first-secret-password" }, { username: "second", password: 987654321 }],
  })};\n`);
  const file = path.join(directory, "bad-password.ndjson");
  const result = run([file, "--cost=10", `--from=${from}`]);

  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.notEqual(result.stderr, "");
  assert.equal(result.stderr.includes("first-secret-password"), false);
  assert.equal(result.stderr.includes("987654321"), false);
  assert.equal(fs.existsSync(file), false);
  assert.equal(fs.existsSync(`${file}.partial`), false);
});

test("removes the file when the export fails part way", async () => {
  const file = path.join(directory, "partial.ndjson");
  const users = [{ username: "first", password: "first-password" }, { username: "second", password: null }];

  await assert.rejects(exporter.exportUsers(users, file, { cost: 10 }));
  assert.equal(fs.existsSync(file), false);
  assert.equal(fs.existsSync(`${file}.partial`), false);
});

test("accepts only bcrypt costs from 10 to 12, the most Udibo imports", async () => {
  assert.equal(exporter.DEFAULT_COST, 12);
  for (const cost of [9, 13, 10.5]) {
    const file = path.join(directory, `cost-${cost}.ndjson`);
    await assert.rejects(exporter.exportUsers(seed.users, file, { cost }), RangeError);
    assert.equal(fs.existsSync(file), false);
  }

  const file = path.join(directory, "cost-cli.ndjson");
  assert.equal(run([file, "--cost=13"]).status, 2);
  assert.equal(fs.existsSync(file), false);
});

test("needs an output file and never falls back to stdout", () => {
  const result = run([]);

  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /Usage: npm run export:users -- <file>/);
});

for (const [signal, code] of [["SIGINT", 130], ["SIGTERM", 143], ["SIGHUP", 129]]) {
  test(`stops promptly and leaves no file behind when interrupted with ${signal} part way`, async () => {
    const from = usersModule(200);
    const file = path.join(directory, `interrupted-${signal}.ndjson`);
    const child = childProcess.spawn(process.execPath, [SCRIPT, file, `--from=${from}`], { stdio: "ignore" });
    const exited = new Promise((resolve) => {
      child.once("exit", (exitCode, exitSignal) => resolve({ code: exitCode, signal: exitSignal }));
    });

    try {
      const deadline = Date.now() + 20000;
      while (!hasRecord(file) && !hasRecord(`${file}.partial`)) {
        assert.ok(Date.now() < deadline, "the export wrote no record within 20 seconds");
        assert.equal(child.exitCode, null, "the export finished before it could be interrupted");
        await wait(50);
      }
      child.kill(signal);
      const interrupted = Date.now();
      const result = await exited;

      assert.ok(Date.now() - interrupted < 5000, `the export kept hashing after ${signal}`);
      assert.equal(result.code, code);
      assert.equal(fs.existsSync(file), false, `the interrupted export left ${file}`);
      assert.equal(fs.existsSync(`${file}.partial`), false, `the interrupted export left ${file}.partial`);
    } finally {
      child.kill();
    }
  });
}

test("with --remote-password, names each user by their id and writes no password or hash", () => {
  const file = path.join(directory, "remote-password.ndjson");
  const result = run([file, "--remote-password"]);

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.deepEqual(readRecords(file), seed.users.map((user) => ({
    username: user.username,
    remotePassword: { subject: user.id, login: user.username },
  })));
  const contents = fs.readFileSync(file, "utf8");
  assert.equal(contents.includes("legacyCredential"), false);
  for (const user of seed.users) {
    assert.equal(contents.includes(user.password), false, `${user.username}'s password is in the file`);
    assert.equal(result.stderr.includes(user.password), false, `${user.username}'s password is on stderr`);
  }
});

test("with --remote-password, refuses a user with no id and leaves no file", async () => {
  const file = path.join(directory, "remote-password-no-id.ndjson");
  const users = [{ id: "user-first", username: "first", password: "first-password" }, { username: "second", password: "second-password" }];

  await assert.rejects(exporter.exportUsers(users, file, { remotePassword: true }), /"second" has no id/);
  assert.equal(fs.existsSync(file), false);
  assert.equal(fs.existsSync(`${file}.partial`), false);
});

test("refuses --remote-password together with a bcrypt cost", () => {
  const file = path.join(directory, "remote-password-cost.ndjson");
  const result = run([file, "--remote-password", "--cost=10"]);

  assert.equal(result.status, 2);
  assert.match(result.stderr, /--remote-password/);
  assert.equal(fs.existsSync(file), false);
});
