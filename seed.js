module.exports = {
  clients: [
    {
      id: "example-client",
      secret: "example-secret",
      grants: ["authorization_code", "refresh_token"],
      redirectUris: ["http://localhost:3000/callback"],
    },
    {
      id: "other-client",
      secret: "other-secret",
      grants: ["authorization_code", "refresh_token"],
      redirectUris: ["http://localhost:3002/callback"],
    },
    {
      id: "public-client",
      grants: ["authorization_code", "refresh_token"],
      redirectUris: ["http://localhost:3004/callback"],
    },
  ],
  users: [
    { id: "user-alice", username: "alice", password: "alice-password" },
    { id: "user-bob", username: "bob", password: "bob-password" },
  ],
};
