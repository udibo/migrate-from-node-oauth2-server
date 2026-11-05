# Upstream

The files in this commit are copied verbatim from the authorization code
provider of
[`node-oauth/node-oauth2-server-examples`](https://github.com/node-oauth/node-oauth2-server-examples),
the examples repository of `@node-oauth/oauth2-server`:

- Source: https://github.com/node-oauth/node-oauth2-server-examples/tree/57bd76f52cf0c236d0d58c9e47d2d79efdb44a6f/authorization-code/provider
- Upstream commit: `57bd76f52cf0c236d0d58c9e47d2d79efdb44a6f` (2026-02-04);
  the provider itself last changed in
  `15c28da7195cc31594a6cd9453c2fbba1d02f70f` (2025-09-04).
- License: MIT, Copyright (c) 2021 node-oauth — see [LICENSE](LICENSE), copied
  from the upstream repository root.

`.env.example`, `db.js`, `index.js`, `model.js`, `package.json` and
`package-lock.json` come from `authorization-code/provider/`. `README.md` is
`authorization-code/README.md`, one directory up, which covers the provider
and the upstream client application. All of these files are unchanged in the
first commit; later commits record every change made to them.

## From upstream's client

Upstream's client application (`authorization-code/client/`) is not part of
this repository, with one exception. `views/authorize.ejs` is a copy of
`authorization-code/client/views/authorize.ejs` at the same commit, added
after the first commit because the provider renders an `authorize` view it
does not include. It differs from upstream's file in three places:

1. The form posts to `/oauth/authorize` on this server, instead of
   `<%= authServer %>/oauth/authorize`.
2. The hidden `response_type` field carries the request's `response_type`
   (`<%= responseType %>`), instead of the fixed `code`.
3. The `/styles.css` stylesheet link is removed; the provider serves no
   stylesheet.

Later commits record any further change to it.
