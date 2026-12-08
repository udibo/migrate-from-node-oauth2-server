const crypto = require("crypto");
const { Scope, Secret } = require("@udibo/oauth2/server");
const {
  authorizationCodeServiceDefaults,
  defaultTokenPolicy,
} = require("@udibo/oauth2/server/authorization");

const enabledScopes = ["read", "write"];
const defaultScope = "read";

function equalSecrets(presented, expected) {
  const a = crypto.createHash("sha256").update(presented).digest();
  const b = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

function toClient(client) {
  return {
    id: client.id,
    confidential: Boolean(client.secret),
    grants: client.grants,
    redirectUris: client.redirectUris,
  };
}

function toUser(user) {
  return { id: user.id, username: user.username };
}

function live(record) {
  return record && !record.revokedAt ? record : undefined;
}

// Secrets print as [REDACTED], so the in-memory records hold their exposed
// text and every read wraps it again.
function exposed(value) {
  return value instanceof Secret ? value.expose() : value;
}

function toRecord(token) {
  const record = { ...token, accessToken: exposed(token.accessToken) };
  for (const field of ["refreshToken", "code"]) {
    if (token[field] !== undefined) {
      record[field] = exposed(token[field]);
    }
  }
  return record;
}

function toToken(record) {
  if (!record) {
    return undefined;
  }
  const { id, revokedAt, ...token } = record;
  for (const field of ["accessToken", "refreshToken", "code"]) {
    if (token[field] !== undefined) {
      token[field] = new Secret(token[field]);
    }
  }
  return token;
}

class ClientService {
  constructor(db) {
    this.db = db;
  }

  async get(id) {
    const client = this.db.findClientById(id);
    return client ? toClient(client) : undefined;
  }

  async getAuthenticated(id, secret) {
    const client = this.db.findClientById(id);
    if (!client) {
      return undefined;
    }
    if (!client.secret) {
      return secret ? undefined : toClient(client);
    }
    return secret && equalSecrets(secret, client.secret) ? toClient(client) : undefined;
  }

  async getUser(client) {
    const stored = this.db.findClientById(typeof client === "string" ? client : client.id);
    const user = stored && stored.userId ? this.db.findUserById(stored.userId) : undefined;
    return user ? toUser(user) : undefined;
  }
}

class UserService {
  constructor(db) {
    this.db = db;
  }

  async get(id) {
    const user = this.db.findUserById(id);
    return user ? toUser(user) : undefined;
  }

  async getAuthenticated(username, password) {
    const user = this.db.findUser(username, password);
    return user ? toUser(user) : undefined;
  }
}

/**
 * Which scope a token gets and when it expires. A request without a scope
 * gets `read`, as the old model's `validateScope` gave it; a scope outside
 * read and write is refused.
 */
function tokenPolicy(lifetimes) {
  return {
    ...defaultTokenPolicy(lifetimes),
    async acceptedScope(client, user, scope) {
      const requested = scope ? scope.toString().split(" ").filter(Boolean) : [];
      if (requested.length === 0) {
        return user ? { kind: "grant", scope: new Scope(defaultScope) } : { kind: "accept" };
      }
      return requested.every((s) => enabledScopes.includes(s)) ? { kind: "accept" } : { kind: "reject" };
    },
  };
}

function tokenGenerator() {
  return {
    generateAccessToken: async () => crypto.randomBytes(32).toString("hex"),
    generateRefreshToken: async () => crypto.randomBytes(32).toString("hex"),
  };
}

class TokenStore {
  constructor(db) {
    this.db = db;
    this.revokedFamilies = new Set();
  }

  async getToken(accessToken) {
    return toToken(live(this.db.findTokenByAccessToken(accessToken)));
  }

  async getRefreshToken(refreshToken) {
    return toToken(live(this.db.findTokenByRefreshToken(refreshToken)));
  }

  async getRevokedRefreshToken(refreshToken) {
    const record = this.db.findTokenByRefreshToken(refreshToken);
    return record && record.revokedAt ? toToken(record) : undefined;
  }

  async save(token) {
    if (token.refreshToken !== undefined) {
      throw new TypeError("save takes no refresh token; use saveRefreshToken");
    }
    this.db.saveToken(toRecord(token));
    return token;
  }

  async saveRefreshToken(token) {
    this.store(token);
    return token;
  }

  store(token) {
    const record = this.db.saveToken(toRecord(token));
    if (token.familyId && this.revokedFamilies.has(token.familyId)) {
      record.revokedAt = new Date();
    }
    return record;
  }

  async revoke(value, tokenType) {
    const record = tokenType === "refresh_token"
      ? this.db.findTokenByRefreshToken(value)
      : this.db.findTokenByAccessToken(value);
    return this.revokeRecord(record);
  }

  revokeRecord(record) {
    if (!live(record)) {
      return false;
    }
    record.revokedAt = new Date();
    return true;
  }

  rotate(current, next) {
    const familyId = current.familyId || next.familyId;
    return this.db.withLock("family:" + familyId, async () => {
      if (!live(this.db.findTokenByRefreshToken(exposed(current.refreshToken)))) {
        return undefined;
      }
      await this.beforeRotationCommit();
      const record = live(this.db.findTokenByRefreshToken(exposed(current.refreshToken)));
      if (!record || [record.familyId, next.familyId].some((id) => id && this.revokedFamilies.has(id))) {
        return undefined;
      }
      this.store(next);
      record.revokedAt = new Date();
      record.rotatedAt = record.revokedAt;
      return next;
    });
  }

  async hasLiveRefreshToken(familyId) {
    const now = Date.now();
    return this.db.findTokens((record) =>
      live(record) &&
      record.familyId === familyId &&
      record.refreshToken &&
      (!record.refreshTokenExpiresAt || record.refreshTokenExpiresAt.getTime() > now)
    ).length > 0;
  }

  async isWithinReplayGrace(tombstone, graceSeconds) {
    const record = this.db.findTokenByRefreshToken(exposed(tombstone.refreshToken));
    if (!record || !record.rotatedAt) {
      return false;
    }
    return Date.now() - record.rotatedAt.getTime() <= graceSeconds * 1000;
  }

  exchangeCode(code, authorizationCode, token) {
    return this.db.withLock("code:" + code, async () => {
      if (!this.db.findAuthorizationCode(code)) {
        return { kind: "claimed" };
      }
      await this.beforeExchangeCommit();
      if (!this.db.findAuthorizationCode(code)) {
        return { kind: "claimed" };
      }
      this.store({ ...token, code });
      this.db.deleteAuthorizationCode(code);
      return { kind: "exchanged", token };
    });
  }

  revokeCode(code, client, codeVerifierHash) {
    return this.db.withLock("code:" + code, async () => {
      const issued = this.db.findTokens((record) => record.code === code);
      if (issued.length === 0) {
        return false;
      }
      if (client && issued[0].client.id !== client.id) {
        return false;
      }
      if (codeVerifierHash !== undefined && issued[0].codeVerifierHash !== codeVerifierHash) {
        return false;
      }
      for (const record of issued) {
        this.revokeRecord(record);
        if (record.familyId) {
          await this.revokeFamily(record.familyId);
        }
      }
      return true;
    });
  }

  revokeFamily(familyId) {
    return this.db.withLock("family:" + familyId, async () => {
      this.revokedFamilies.add(familyId);
      let revoked = false;
      for (const record of this.db.findTokens((r) => r.familyId === familyId)) {
        revoked = this.revokeRecord(record) || revoked;
      }
      return revoked;
    });
  }

  async revokeByUser(userId) {
    const owned = (record) => record.user && record.user.id === userId;
    const families = new Set(
      this.db.findTokens((record) => owned(record) && record.familyId).map((record) => record.familyId)
    );
    let revoked = false;
    for (const familyId of families) {
      revoked = (await this.revokeFamily(familyId)) || revoked;
    }
    for (const record of this.db.findTokens(owned)) {
      revoked = this.revokeRecord(record) || revoked;
    }
    return revoked;
  }

  async beforeRotationCommit() {}

  async beforeExchangeCommit() {}
}

class AuthorizationCodeService {
  constructor(db, options = {}) {
    this.db = db;
    this.expiresAt = authorizationCodeServiceDefaults(options).expiresAt;
  }

  async generateCode() {
    return crypto.randomBytes(16).toString("hex");
  }

  async get(code) {
    const stored = this.db.findAuthorizationCode(code);
    return stored ? { ...stored, code: new Secret(stored.code) } : undefined;
  }

  async save(authorizationCode) {
    this.db.saveAuthorizationCode({ ...authorizationCode, code: exposed(authorizationCode.code) });
    return authorizationCode;
  }

  async revoke(code) {
    return this.db.withLock("code:" + code, async () => this.db.deleteAuthorizationCode(code));
  }
}

module.exports = {
  AuthorizationCodeService,
  ClientService,
  TokenStore,
  UserService,
  tokenGenerator,
  tokenPolicy,
};
