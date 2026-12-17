# authr_plugins

Plugins for [Authr](https://github.com/joatloa/authr). 

## Plugins

#### Auth

The `auth` plugin is the authentication implementation. It registers Authr's authentication routes on the shared router and owns its schema, migrations, and SQLx persistence through a `SqlxPool`:

- Email/password sign-up and sign-in, email verification, password reset and email change.
- Social sign-in (OAuth 2.0 and OIDC) with account linking.
- Sessions: cookie-based, rolling refresh, freshness checks, revoke one/all/others.
- Profile updates and account deletion.
- SQLx persistence with embedded migrations for MySQL, PostgreSQL and SQLite.
