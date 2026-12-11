# authr

**A modular authentication library for Rust applications.**

`authr` is a Rust authentication library designed to provide the building blocks for authentication without tying the core authentication logic to a web framework or a specific database.

The project is split into focused crates:

| Crate              | Responsibility                                                                           |
| ------------------ | ---------------------------------------------------------------------------------------- |
| `authr`            | Convenience facade                                                                       |
| `authr_common`     | Shared domain types                                                                      |
| `authr_core`       | Configuration, runtime context, cryptography, storage abstraction, and database contract |
| `authr_oauth`      | OAuth 2.0 and OpenID Connect clients and provider abstractions                           |
| `authr_database`   | Database implementations                                                                 |
| `authr_http`       | Uniroute handlers, routes, cookies, and middleware                                      |

The HTTP API is backend-independent through Uniroute. Choose a Uniroute server adapter in your application; Authr does not start or configure the host server.

## Features

### Authentication

- Email and password sign-up and sign-in.
- Argon2 password hashing.
- Password reset flows.
- Optional email verification, including configurable delivery integrations.
- OAuth 2.0 sign-in using authorization-code flow and PKCE.
- OpenID Connect discovery, ID token validation, and provider logout support.

### User and account management

- Update user profile information.
- Change email addresses through a confirmation and verification flow.
- Delete user accounts immediately or through an optional verification-email flow.
- Link and unlink social accounts.
- Configure account-linking policies, including trusted providers and email matching rules.
- List linked accounts and retrieve or refresh provider access tokens.

### Session management

- Create and validate sessions.
- Configurable session lifetime and refresh behavior.
- List active sessions.
- Revoke one session, all sessions, or all other sessions.
- Session freshness checks for sensitive operations.

### Security and infrastructure

- Hashed session tokens and derived application secrets.
- Optional encryption of persisted OAuth tokens.
- CSRF and origin protection in the HTTP integration.
- Configurable rate limiting, including per-route rules.
- Backend-independent HTTP routes with a configurable route prefix.

### Database support

- In-memory `redb` backend for development and testing.
- Diesel-backed MySQL, PostgreSQL, and SQLite backends.
- Database migrations for the SQL backends.

## Installation

Add the facade crate to your `Cargo.toml`.

The default features enable the backend-independent HTTP API and the in-memory `redb` backend:

```toml
[dependencies]
authr = "0.3"
```

### Choosing a database backend

Disable default features when selecting a Diesel backend. Enable `http` for Authr's HTTP API and the database feature you want:

```toml
# MySQL
authr = { version = "0.3", default-features = false, features = ["http", "mysql"] }

# PostgreSQL
authr = { version = "0.3", default-features = false, features = ["http", "postgres"] }

# SQLite
authr = { version = "0.3", default-features = false, features = ["http", "sqlite"] }
```

The `redb` backend is enabled by default. It is an in-memory backend and is best suited to development, tests, and benchmarks rather than durable application data.

## Quick start

This example hosts Authr's Uniroute router with Actix Web. The host framework and its Uniroute adapter are application dependencies:

```rust
use std::{error::Error, sync::Arc};

use actix_web::{web, App, HttpServer};
use uniroute::adapters::actix_adapter;
use authr::{
    core::config::AuthrConfig,
    core::context::AuthrContext,
    database::redb::RedbDatabase,
    http::router,
};

#[actix_web::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let secret = std::env::var("AUTHR_SECRET")?;
    let config = AuthrConfig::new("My Application", "http://127.0.0.1:6767", secret);
    let database = Arc::new(RedbDatabase::new()?);
    let context = AuthrContext::new(database, config).await?;
    let authr_router = web::Data::new(router::create_router(context));

    HttpServer::new(move || {
        App::new()
            .app_data(authr_router.clone())
            .default_service(web::route().to(actix_adapter::handler))
    })
    .bind(("127.0.0.1", 6767))?
    .run()
    .await?;

    Ok(())
}
```

Add `actix-web` and `uniroute` with its `actix` feature to your application's dependencies for this example. Set `AUTHR_SECRET` to a secret containing at least 32 bytes. For production deployments, use a securely generated secret and a persistent database backend.

The example above uses `redb`. For a SQL backend, initialize the selected adapter and pass it to `AuthrContext::new` in the same way:

```rust
use std::sync::Arc;

use authr::{
    core::config::AuthrConfig,
    core::context::AuthrContext,
    database::diesel::DieselDatabase,
};

// Inside an async function:
let config = AuthrConfig::new("My Application", base_url, secret);
let database = Arc::new(DieselDatabase::from_url(&database_url).await?);
let context = AuthrContext::new(database, config).await?;
let authr_router = authr::http::router::create_router(context);
```

Mount the returned router using the Uniroute adapter for your chosen server. The adapter's available request metadata determines what client connection details can be used by middleware; do not trust forwarded client-IP headers unless your host validates them.

For more examples, see the [examples directory](./examples).

## Configuration

Create an `AuthrConfig` with:

```rust
let config = AuthrConfig::new(
    "My Application",
    "https://example.com",
    secret,
);
```

The default authentication route prefix is `/api/auth`. The configuration exposes settings for:

- Email and password authentication, including password length limits, sign-up behavior, email-verification requirements, and password-reset token lifetime.
- Email verification, including token lifetime, automatic sign-in after verification, and whether verification messages are sent on sign-up or sign-in.
- Email changes, including whether unverified users can update their email without verification.
- Sessions, including expiration, refresh age, and freshness requirements.
- Account linking, including implicit linking, trusted providers, unlinking policy, and OAuth token encryption.
- User account deletion and its verification-token lifetime.
- Global and custom HTTP rate limits.
- Social authentication providers.

Email delivery is application-integrated. Implement the relevant sender trait and configure it for the feature you enable; Authr does not require a particular email provider.

For example, the available integration traits include `EmailVerificationSender`, `PasswordResetSender`, and `DeleteAccountVerificationSender`.

## HTTP endpoints

With the default route prefix (`/api/auth`), the Actix integration exposes the following routes.

| Area               | Endpoint                   | Method |
| ------------------ | -------------------------- | ------ |
| Authentication     | `/sign-up`                 | `POST` |
| Authentication     | `/sign-in/email`           | `POST` |
| Authentication     | `/sign-in/social`          | `POST` |
| Authentication     | `/callback/{provider}`     | `GET`  |
| Authentication     | `/sign-out`                | `POST` |
| Authentication     | `/get-session`             | `GET`  |
| Password           | `/request-password-reset`  | `POST` |
| Password           | `/reset-password/{token}`  | `GET`  |
| Password           | `/reset-password`          | `POST` |
| Email verification | `/send-verification-email` | `POST` |
| Email verification | `/verify-email`            | `GET`  |
| User               | `/update-user`             | `POST` |
| User               | `/delete-user`             | `POST` |
| User               | `/delete-user/callback`    | `GET`  |
| Password           | `/verify-password`         | `POST` |
| Password           | `/change-password`         | `POST` |
| Password           | `/set-password`            | `POST` |
| Accounts           | `/list-accounts`           | `GET`  |
| Accounts           | `/get-access-token`        | `POST` |
| Accounts           | `/refresh-token`           | `POST` |
| Accounts           | `/account-info`            | `GET`  |
| Accounts           | `/link-account`            | `POST` |
| Accounts           | `/unlink-account`          | `POST` |
| Sessions           | `/list-sessions`           | `GET`  |
| Sessions           | `/revoke-session`          | `POST` |
| Sessions           | `/revoke-sessions`         | `POST` |
| Sessions           | `/revoke-other-sessions`   | `POST` |

Routes that operate on an existing user account require an authenticated session. Sensitive operations may additionally require a fresh session.

## Using the crates independently

The facade is optional. Applications can depend on individual crates when they need more control over integration:

- Use `authr_core` for configuration, runtime context, cryptography, storage, and the `AuthDatabase` contract.
- Use `authr_database` for the supplied database adapters.
- Use `authr_http` when integrating the handlers and middleware into an existing Actix Web application.
- Use `authr_oauth` to work directly with the OAuth 2.0 and OpenID Connect abstractions.

## Future features

The following capabilities are not implemented yet and are planned or under consideration:

- **Custom user fields** — support application-defined user fields without requiring changes to Authr's built-in user model and database schema.
- **More built-in OAuth/OIDC providers** — expand the set of ready-to-use providers beyond Google. Custom providers can already be supplied through the provider abstraction.
- **Additional web-framework integrations** — provide integrations beyond the current Actix Web adapter.

This list describes future work, not functionality available in the current release.

## Documentation

- API documentation: [docs.rs/authr](https://docs.rs/authr)

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
