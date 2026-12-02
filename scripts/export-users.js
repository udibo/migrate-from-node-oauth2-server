/**
 * Writes the users the step-1 server loaded from seed.js to an NDJSON file
 * for Udibo's user import, one `{ "username", "legacyCredential" }` record per
 * line. Each plain-text password is hashed with bcrypt on the way out, so the
 * file never holds a password, but it does hold a hash of every password:
 * treat it as a credential, and delete it once the import is verified.
 *
 *   npm run export:users -- <file> [--cost=10|11|12] [--from=<module>]
 *   npm run export:users -- <file> --remote-password [--from=<module>]
 *
 * With `--remote-password` (step 4) each record carries
 * `{ "username", "remotePassword": { "subject", "login" } }` instead, naming
 * the user by their `id`, and no hash: Udibo checks the password against
 * `npm run password-check` at the user's first sign-in.
 *
 * `--from` names the module that holds the users (`seed.js` by default); it
 * must export `{ users: [{ username, password }] }`. The records go to
 * <file>.partial, created with mode 0600, which becomes <file> only once
 * every user is written; the command refuses a path that already exists, and
 * removes the partial file when it fails or is interrupted (SIGHUP, SIGINT,
 * SIGTERM).
 * It never writes the records to stdout.
 */

const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");

const MIN_COST = 10;
const MAX_COST = 12;
const DEFAULT_COST = MAX_COST;
const FILE_MODE = 0o600;
const SIGNAL_EXIT_CODES = { SIGHUP: 129, SIGINT: 130, SIGTERM: 143 };
const DEFAULT_SOURCE = path.join(__dirname, "..", "seed.js");
const USAGE = `Usage: npm run export:users -- <file> [--cost=${MIN_COST}..${MAX_COST} | --remote-password] [--from=<module>]`;

function checkCost(cost) {
  if (!Number.isInteger(cost) || cost < MIN_COST || cost > MAX_COST) {
    throw new RangeError(`The bcrypt cost must be a whole number from ${MIN_COST} to ${MAX_COST}, not ${cost}`);
  }
  return cost;
}

function refuseExisting(file) {
  if (fs.existsSync(file)) {
    const error = new Error(`${file} already exists`);
    error.code = "EEXIST";
    throw error;
  }
}

function remotePasswordRecord(user) {
  if (typeof user.id !== "string" || user.id === "") {
    throw new TypeError(`The user ${JSON.stringify(user.username)} has no id to name it by`);
  }
  return { username: user.username, remotePassword: { subject: user.id, login: user.username } };
}

/**
 * Exports `users` (`{ id, username, password }` each, any iterable) to a new
 * file at `file`, writing `<file>.partial` and moving it into place once
 * complete. Resolves with `{ count, truncated }`: the users written, and how
 * many of their passwords are longer than the 72 bytes bcrypt reads. Rejects,
 * leaving neither file, when the export fails or `options.signal` aborts.
 * `options.remotePassword` writes step 4's `remotePassword` records instead
 * of bcrypt hashes, and then counts nothing as truncated.
 */
async function exportUsers(users, file, options = {}) {
  const remotePassword = Boolean(options.remotePassword);
  const cost = remotePassword ? undefined : checkCost(options.cost === undefined ? DEFAULT_COST : options.cost);
  const { signal } = options;
  const partial = `${file}.partial`;

  refuseExisting(file);
  let fd = fs.openSync(partial, "wx", FILE_MODE);
  let count = 0;
  let truncated = 0;

  try {
    fs.fchmodSync(fd, FILE_MODE);
    for (const user of users) {
      signal?.throwIfAborted();
      const record = remotePassword
        ? remotePasswordRecord(user)
        : { username: user.username, legacyCredential: await bcrypt.hash(user.password, cost) };
      fs.writeSync(fd, JSON.stringify(record) + "\n");
      count += 1;
      if (!remotePassword && bcrypt.truncates(user.password)) {
        truncated += 1;
      }
    }
    signal?.throwIfAborted();
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.linkSync(partial, file);
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
    fs.rmSync(partial, { force: true });
  }

  return { count, truncated };
}

function parseArguments(args) {
  let file;
  let cost;
  let from = DEFAULT_SOURCE;
  let remotePassword = false;

  for (const arg of args) {
    const costMatch = /^--cost=(.*)$/.exec(arg);
    const fromMatch = /^--from=(.+)$/.exec(arg);
    if (costMatch) {
      cost = Number(costMatch[1]);
    } else if (fromMatch) {
      from = path.resolve(fromMatch[1]);
    } else if (arg === "--remote-password") {
      remotePassword = true;
    } else if (arg.startsWith("-") || file !== undefined) {
      throw new TypeError(USAGE);
    } else {
      file = arg;
    }
  }

  if (!file || (remotePassword && cost !== undefined)) {
    throw new TypeError(USAGE);
  }
  if (remotePassword) {
    return { file, from, remotePassword };
  }
  return { file, from, cost: cost === undefined ? DEFAULT_COST : checkCost(cost) };
}

function loadUsers(from) {
  const { users } = require(from);
  if (!Array.isArray(users)) {
    throw new TypeError(`${from} exports no users array`);
  }
  return users;
}

/**
 * Runs the command with `args` (the arguments after the script name). Resolves
 * with the exit code; reports to stderr, never the records.
 */
async function main(args) {
  let options;
  try {
    options = parseArguments(args);
  } catch (error) {
    console.error(error.message);
    return 2;
  }

  const controller = new AbortController();
  const interrupt = (signal) => controller.abort(signal);
  for (const signal of Object.keys(SIGNAL_EXIT_CODES)) {
    process.on(signal, interrupt);
  }

  try {
    const { count, truncated } = await exportUsers(loadUsers(options.from), options.file, {
      cost: options.cost,
      remotePassword: options.remotePassword,
      signal: controller.signal,
    });
    if (options.remotePassword) {
      console.error(`Exported ${count} users to ${options.file} (each with a remotePassword, mode 0600).`);
      console.error("The file holds no password or hash. Delete it once the import is verified.");
      return 0;
    }
    console.error(`Exported ${count} users to ${options.file} (bcrypt cost ${options.cost}, mode 0600).`);
    if (truncated > 0) {
      console.error(`${truncated} of the passwords are longer than 72 bytes; bcrypt checks only their first 72.`);
    }
    console.error("The file holds a hash of every password. Delete it once the import is verified.");
    return 0;
  } catch (error) {
    if (controller.signal.aborted) {
      console.error("Interrupted; no file was written.");
      return SIGNAL_EXIT_CODES[controller.signal.reason];
    }
    console.error(error.code === "EEXIST"
      ? `${options.file} (or ${options.file}.partial) already exists; choose a new path.`
      : error.message);
    return 1;
  } finally {
    for (const signal of Object.keys(SIGNAL_EXIT_CODES)) {
      process.off(signal, interrupt);
    }
  }
}

module.exports = { exportUsers, main, MIN_COST, MAX_COST, DEFAULT_COST };

if (require.main === module) {
  main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
