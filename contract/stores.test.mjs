/**
 * The in-memory stores in db.js and model.js, run through @udibo/oauth2's
 * contract suites. Every case starts from an empty store.
 */

import { BasicScope } from "@udibo/oauth2/server";
import {
  runAuthorizationCodeServiceContractTests,
  runClientServiceContractTests,
  runCodeExchangeContractTests,
  runTokenReaderContractTests,
  runTokenRotationContractTests,
  runTokenStoreContractTests,
  runUserServiceContractTests,
} from "@udibo/oauth2/testing/contract";
import DB from "../db.js";
import model from "../model.js";

let db = new DB();

function makeUser(seq) {
  return { id: "user-" + seq, username: "user" + seq };
}

async function addUser(service, user, password) {
  db.saveUser({ ...user, password });
}

async function addClient(service, client, secret, ownerUserId) {
  db.saveClient({
    id: client.id,
    secret,
    grants: client.grants || [],
    redirectUris: client.redirectUris || [],
    userId: ownerUserId,
  });
}

class HeldTokenStore extends model.TokenStore {
  constructor(store, barriers) {
    super(store);
    this.barriers = barriers;
  }

  beforeRotationCommit() {
    return this.barriers.afterClaim();
  }

  beforeExchangeCommit() {
    return this.barriers.afterClaim();
  }
}

async function makeServices(barriers) {
  db = new DB();
  return {
    userService: new model.UserService(db),
    clientService: new model.ClientService(db),
    tokenService: barriers ? new HeldTokenStore(db, barriers) : new model.TokenStore(db),
    authorizationCodeService: new model.AuthorizationCodeService(db),
  };
}

runUserServiceContractTests({
  makeService: async () => (await makeServices()).userService,
  addUser,
  makeUser,
});

runClientServiceContractTests({ makeServices: () => makeServices(), addUser, addClient, makeUser });

runAuthorizationCodeServiceContractTests({ makeServices: () => makeServices(), addUser, addClient, makeUser });

runTokenStoreContractTests({ makeServices: () => makeServices(), addUser, addClient, makeUser });

runTokenRotationContractTests({ makeServices, addUser, addClient, makeUser });

runCodeExchangeContractTests({ makeServices, addUser, addClient, makeUser });

runTokenReaderContractTests({
  setup: async () => {
    const services = await makeServices();
    const user = makeUser(1);
    const client = { id: "reader-client", grants: ["authorization_code"] };
    await addUser(services.userService, user, "pw");
    await addClient(services.clientService, client);
    const token = (scope) => ({
      accessToken: crypto.randomUUID(),
      accessTokenExpiresAt: new Date(Date.now() + 60_000),
      client,
      user,
      scope: new BasicScope(scope),
    });
    const valid = await services.tokenService.save(token("read write"));
    const revoked = await services.tokenService.save(token("read"));
    await services.tokenService.revoke(revoked.accessToken, "access_token");
    return {
      reader: services.tokenService,
      validAccessToken: valid.accessToken,
      expected: { clientId: client.id, userId: user.id, scope: "read write" },
      invalidAccessTokens: ["never-issued", revoked.accessToken],
    };
  },
});
