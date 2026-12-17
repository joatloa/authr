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

All authentication handlers and database operations use the configured `authr_core::crypto::AuthrCrypto` provider for password hashing/verification (including dummy hashing on failed sign-in), session-token and verification-identifier hashing/verification, and encryption/decryption. Configure custom implementations with `Authr::crypto` and `AuthrCryptoConfig`; see the [Authr documentation](https://github.com/joatloa/authr#custom-cryptography) for examples and stored-data compatibility warnings.
