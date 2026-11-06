const crypto = require("crypto");
const { BasicScope } = require("@udibo/oauth2/server");
const {
  AbstractAuthorizationCodeService,
  AbstractTokenService,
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

function toToken(record) {
  if (!record) {
    return undefined;
  }
  const { id, revokedAt, ...token } = record;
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

class TokenService extends AbstractTokenService {
  constructor(db, options) {
    super(options);
    this.db = db;
  }

  async acceptedScope(client, user, scope) {
    const requested = scope ? scope.toString().split(" ").filter(Boolean) : [];
    if (requested.length === 0) {
      return user ? new BasicScope(defaultScope) : scope;
    }
    return requested.every((s) => enabledScopes.includes(s)) ? scope : false;
  }

  async generateAccessToken() {
    return crypto.randomBytes(32).toString("hex");
  }

  async generateRefreshToken() {
    return crypto.randomBytes(32).toString("hex");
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
    this.db.saveToken(token);
    return token;
  }

  async revoke(token, hint) {
    if (typeof token !== "string") {
      return this.revokeRecord(
        token.refreshToken
          ? this.db.findTokenByRefreshToken(token.refreshToken)
          : this.db.findTokenByAccessToken(token.accessToken)
      );
    }
    const lookups = hint === "refresh_token"
      ? [this.db.findTokenByRefreshToken(token), this.db.findTokenByAccessToken(token)]
      : [this.db.findTokenByAccessToken(token), this.db.findTokenByRefreshToken(token)];
    return this.revokeRecord(lookups.find(live));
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
      if (!live(this.db.findTokenByRefreshToken(current.refreshToken))) {
        return undefined;
      }
      await this.beforeRotationCommit();
      const record = live(this.db.findTokenByRefreshToken(current.refreshToken));
      if (!record) {
        return undefined;
      }
      this.db.saveToken(next);
      record.revokedAt = new Date();
      record.rotatedAt = record.revokedAt;
      return next;
    });
  }

  exchangeCode(authorizationCode, token) {
    return this.db.withLock("code:" + authorizationCode.code, async () => {
      if (!this.db.findAuthorizationCode(authorizationCode.code)) {
        return undefined;
      }
      await this.beforeExchangeCommit();
      this.db.saveToken(token);
      this.db.deleteAuthorizationCode(authorizationCode.code);
      return token;
    });
  }

  revokeCode(code, client, codeVerifierHash) {
    return this.db.withLock("code:" + code, async () => {
      const issued = this.db.findTokens((record) =>
        record.code === code &&
        (!client || record.client.id === client.id) &&
        (!codeVerifierHash || record.codeVerifierHash === codeVerifierHash)
      );
      let revoked = false;
      for (const record of issued) {
        revoked = this.revokeRecord(record) || revoked;
        if (record.familyId) {
          revoked = (await this.revokeFamily(record.familyId)) || revoked;
        }
      }
      return revoked;
    });
  }

  revokeFamily(familyId) {
    return this.db.withLock("family:" + familyId, async () => {
      let revoked = false;
      for (const record of this.db.findTokens((r) => r.familyId === familyId)) {
        revoked = this.revokeRecord(record) || revoked;
      }
      return revoked;
    });
  }

  async beforeRotationCommit() {}

  async beforeExchangeCommit() {}
}

class AuthorizationCodeService extends AbstractAuthorizationCodeService {
  constructor(db, options) {
    super(options);
    this.db = db;
  }

  async generateCode() {
    return crypto.randomBytes(16).toString("hex");
  }

  async get(code) {
    const stored = this.db.findAuthorizationCode(code);
    return stored ? { ...stored } : undefined;
  }

  async save(authorizationCode) {
    this.db.saveAuthorizationCode({ ...authorizationCode });
    return authorizationCode;
  }

  async revoke(authorizationCode) {
    const code = typeof authorizationCode === "string" ? authorizationCode : authorizationCode.code;
    return this.db.withLock("code:" + code, async () => this.db.deleteAuthorizationCode(code));
  }
}

module.exports = {
  AuthorizationCodeService,
  ClientService,
  TokenService,
  UserService,
};
