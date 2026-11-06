const crypto = require("crypto");

class DB {
  constructor () {
    this.clients = new Map();
    this.users = new Map();
    this.tokens = new Map();
    this.accessTokens = new Map();
    this.refreshTokens = new Map();
    this.authorizationCodes = new Map();
    this.locks = new Map();
  }

  saveClient (client) {
    this.clients.set(client.id, client);
    return client;
  }

  findClientById (id) {
    return this.clients.get(id);
  }

  saveUser (user) {
    this.users.set(user.id, user);
    return user;
  }

  findUser (username, password) {
    for (const user of this.users.values()) {
      if (user.username === username && user.password === password) {
        return user;
      }
    }
  }

  findUserById (id) {
    return this.users.get(id);
  }

  saveToken (record) {
    const stored = { ...record, id: crypto.randomUUID() };
    this.tokens.set(stored.id, stored);
    this.accessTokens.set(stored.accessToken, stored.id);
    if (stored.refreshToken) {
      this.refreshTokens.set(stored.refreshToken, stored.id);
    }
    return stored;
  }

  findTokenByAccessToken (accessToken) {
    return this.tokens.get(this.accessTokens.get(accessToken));
  }

  findTokenByRefreshToken (refreshToken) {
    return this.tokens.get(this.refreshTokens.get(refreshToken));
  }

  findTokens (predicate) {
    return Array.from(this.tokens.values()).filter(predicate);
  }

  saveAuthorizationCode (record) {
    this.authorizationCodes.set(record.code, record);
    return record;
  }

  findAuthorizationCode (code) {
    return this.authorizationCodes.get(code);
  }

  deleteAuthorizationCode (code) {
    return this.authorizationCodes.delete(code);
  }

  /**
   * Runs `work` once every earlier holder of `key` has finished, so a step
   * that awaits between reading and writing cannot interleave with another.
   */
  withLock (key, work) {
    const previous = this.locks.get(key) || Promise.resolve();
    const result = previous.then(() => work());
    const settled = result.then(() => {}, () => {});
    this.locks.set(key, settled);
    settled.then(() => {
      if (this.locks.get(key) === settled) {
        this.locks.delete(key);
      }
    });
    return result;
  }
}

module.exports = DB;
