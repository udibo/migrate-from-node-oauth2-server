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

test("stops promptly and leaves no file behind when interrupted with Ctrl-C part way", async () => {
  const from = usersModule(200);
  const file = path.join(directory, "interrupted.ndjson");
  const child = childProcess.spawn(process.execPath, [SCRIPT, file, `--from=${from}`], { stdio: "ignore" });
  const exited = new Promise((resolve) => {
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });

  try {
    const deadline = Date.now() + 20000;
    while (!hasRecord(file) && !hasRecord(`${file}.partial`)) {
      assert.ok(Date.now() < deadline, "the export wrote no record within 20 seconds");
      assert.equal(child.exitCode, null, "the export finished before it could be interrupted");
      await wait(50);
    }
    child.kill("SIGINT");
    const interrupted = Date.now();
    const result = await exited;

    assert.ok(Date.now() - interrupted < 5000, "the export kept hashing after Ctrl-C");

    assert.equal(result.code, 130);
    assert.equal(fs.existsSync(file), false, `the interrupted export left ${file}`);
    assert.equal(fs.existsSync(`${file}.partial`), false, `the interrupted export left ${file}.partial`);
  } finally {
    child.kill();
  }
});
