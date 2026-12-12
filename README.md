# authr

**Plugin-based authentication for Rust web applications.**

Authr gives you email/password auth, social sign-in (OAuth 2.0 and OpenID Connect), sessions and account management as a set of HTTP routes you mount into your own server. It is framework-agnostic through [Uniroute](https://crates.io/crates/uniroute) and stores its data in MySQL, PostgreSQL or SQLite through [SQLx](https://crates.io/crates/sqlx).

> **Status:** `0.1.0`, an early release. The API may change between minor versions. It has not had an independent security audit, so review it before using it to protect production data.

## Crates

| Crate | Purpose |
| --- | --- |
| [`authr`](crates/authr) | Facade. Re-exports the other crates and selects the database backend through features. |
| [`authr_core`](crates/authr_core) | `Authr` builder, global configuration, plugin trait, shared database wrapper, cryptography, CSRF/origin protection and rate limiting. |
| [`authr_plugins`](crates/authr_plugins) | The `auth` plugin: handlers, sessions, SQLx database layer and migrations. |
| [`authr_oauth`](crates/authr_oauth) | OAuth 2.0 and OpenID Connect clients, PKCE, and the provider abstraction (Google included). |

## Features

**Authentication**
- Email and password sign-up and sign-in, with Argon2id hashing (19 MiB, 2 iterations, 1 lane).
- Email verification, password reset, and email change, delivered through traits you implement.
- Social sign-in with the authorization-code flow and PKCE, plus OIDC discovery and ID-token validation.
- Sign-in attempts against unknown users and unknown credentials still run a password hash, so response time does not reveal whether an account exists.

**Accounts and sessions**
- Update profile, change email, change or set a password, delete the account (immediately or after an emailed confirmation).
- Link and unlink social accounts, with configurable linking policy and trusted providers.
- List linked accounts, read provider info, and fetch or refresh provider access tokens.
- Cookie-based sessions with configurable lifetime, rolling refresh and a freshness window for sensitive operations.
- List sessions and revoke one, all, or all other sessions.

**Security**
- Session tokens are stored only as HMAC-SHA256 hashes. Verification identifiers are hashed too.
- OAuth access, refresh and ID tokens are encrypted at rest with ChaCha20-Poly1305. Keys are derived with HKDF from your application secret.
- CSRF protection: state-changing requests that carry cookies, Fetch Metadata or `Origin`/`Referer` headers are checked against your trusted origins.
- Callback URLs are validated against the base URL and trusted origins.
- Built-in in-memory rate limiting, with per-route overrides.
- Session cookies are `HttpOnly`, `Secure` and `SameSite=Lax`.

**Database**
- MySQL, PostgreSQL and SQLite, selected with Cargo features.
- Migrations run automatically when the plugin starts.

## Installation

```toml
[dependencies]
authr = "0.1"   # SQLite by default
```

Choose another backend by turning off default features:

```toml
# PostgreSQL
authr = { version = "0.1", default-features = false, features = ["postgres"] }

# MySQL / MariaDB
authr = { version = "0.1", default-features = false, features = ["mysql"] }
```

You can enable more than one backend; the pool you create decides which is used. Enable the `oauth` feature to re-export `authr_oauth` as `authr::oauth`.

## Quick start

This hosts Authr's router inside Actix Web. Add `actix-web` and `uniroute` (with its `actix` feature) to your own dependencies. A complete, runnable version is in [`examples/actix-sqlite`](examples/actix-sqlite).

```rust
use std::{error::Error, sync::Arc};

use actix_web::{App, HttpServer, web};
use uniroute::adapters::actix_adapter;

use authr::{
    Authr,
    core::config::{AuthrConfig, RateLimitConfig},
    plugins::{
        auth::{AuthPlugin, AuthPluginConfig},
        common::create_pool,
    },
};

#[actix_web::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let secret = std::env::var("AUTHR_SECRET")?; // at least 32 bytes

    let pool = create_pool("sqlite://authr.db?mode=rwc").await?;

    let router = Authr::new()
        .config(AuthrConfig {
            app_name: "My Application".into(),
            base_url: "http://localhost:8080".into(),
            base_path: "/api/auth".into(),
            secret,
            rate_limit: RateLimitConfig::default(),
            trusted_origins: ["http://localhost:3000"].into_iter().collect(),
        })
        .database(Arc::new(pool))
        .plugin(AuthPlugin::new(AuthPluginConfig::default()))
        .build()
        .await?;

    let router = web::Data::new(router);

    HttpServer::new(move || {
        App::new()
            .app_data(router.clone())
            .default_service(web::route().to(actix_adapter::handler))
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await?;

    Ok(())
}
```

`build()` validates the global configuration, runs the plugin's migrations and returns a Uniroute `Router`. Mounting it is up to you. Authr does not start a server.

`create_pool` picks the backend from the URL scheme: `sqlite:`, `postgres://` or `mysql://` (also `mariadb://`).

## Configuration

Settings live in two places.

**`AuthrConfig`** (global):

| Field | Meaning |
| --- | --- |
| `app_name` | Application name. Also used as the OpenAPI title. |
| `base_url` | Public URL of your backend. A single URL (`"https://api.example.com".into()`) or several (`[a, b].into_iter().collect()`; the first is the fallback). |
| `base_path` | Route prefix, such as `/api/auth`. Must start with `/` and not end with one. |
| `secret` | Master secret, at least 32 bytes. All hashing and encryption keys are derived from it. |
| `rate_limit` | `RateLimitConfig`: enable/disable, default window and maximum, per-path rules. |
| `trusted_origins` | Extra origins, such as your frontend, allowed for CSRF checks and callback URLs. |

**`AuthPluginConfig`** (auth plugin):

| Section | Covers |
| --- | --- |
| `authentication.email_and_password` | Enable, disable sign-up, password length limits, require verified email, auto sign-in. |
| `authentication.email_verification` | Enable, send on sign-up or sign-in, auto sign-in after verifying, token lifetime, sender. |
| `authentication.password_reset` | Enable, token lifetime, revoke sessions on reset, sender. |
| `authentication.email_change` | Enable, allow change without verification, sender. |
| `social_providers` | The OAuth/OIDC providers to enable. |
| `security.session` | Lifetime, update age, refresh toggle, freshness window. |
| `security.account` | Account-linking policy and trusted providers. |
| `security.delete_user` | Enable, verification sender, token lifetime. |

> **Keep your secret stable and private.** Changing it invalidates every session and makes stored OAuth tokens undecryptable. Don't log `AuthrConfig`; it holds the secret.

### Sending email

Authr never sends email itself. Implement the traits you need and pass them in as `Arc<dyn ...>`: `EmailVerificationSender`, `PasswordResetSender`, `ChangeEmailSender`, `DeleteAccountVerificationSender`. [`examples/actix-sqlite/src/email_sender.rs`](examples/actix-sqlite/src/email_sender.rs) shows a console implementation.

### Social providers

```rust
use std::sync::Arc;
use authr::plugins::auth::AuthPluginConfig;
use authr::oauth::{GoogleProvider, OAuthProvider, SocialProviders}; // needs the `oauth` feature

let mut config = AuthPluginConfig::default();
config.social_providers = SocialProviders::new([
    Arc::new(GoogleProvider::new("client-id", "client-secret")) as Arc<dyn OAuthProvider>,
]);
```

Google is built in. Implement `OAuthProvider` for any other provider. If a provider supplies an `OidcConfig`, Authr runs OIDC discovery for it **when the plugin starts**, so startup fails if the issuer is unreachable.

## HTTP endpoints

Paths are relative to `base_path`. **Auth** means a valid session cookie is required.

| Method | Path | Auth |
| --- | --- | :---: |
| `POST` | `/sign-up/email` | |
| `POST` | `/sign-in/email` | |
| `POST` | `/sign-in/social` | |
| `GET` | `/callback/{provider}` | |
| `POST` | `/sign-out` | |
| `GET` | `/get-session` | |
| `POST` | `/request-password-reset` | |
| `GET` | `/reset-password/{token}` | |
| `POST` | `/reset-password` | |
| `POST` | `/verify-password` | ✓ |
| `POST` | `/change-password` | ✓ |
| `POST` | `/set-password` | ✓ |
| `POST` | `/send-verification-email` | |
| `GET` | `/verify-email` | |
| `POST` | `/change-email` | ✓ |
| `PATCH` | `/update-user` | ✓ |
| `POST` | `/delete-user` | ✓ |
| `GET` | `/delete-user/callback` | ✓ |
| `GET` | `/list-accounts` | ✓ |
| `GET` | `/account-info` | ✓ |
| `POST` | `/get-access-token` | ✓ |
| `POST` | `/refresh-token` | ✓ |
| `POST` | `/link-social` | ✓ |
| `POST` | `/unlink-account` | ✓ |
| `GET` | `/list-sessions` | ✓ |
| `POST` | `/revoke-session` | ✓ |
| `POST` | `/revoke-sessions` | ✓ |
| `POST` | `/revoke-other-sessions` | ✓ |

Every route is registered with OpenAPI metadata. The session cookie is named `authr_session`.

## Rate limiting

Limits are per client IP and route, and kept in memory in a single process. Built-in rules, which a matching custom rule overrides:

| Routes | Limit |
| --- | --- |
| `/sign-in`, `/sign-up`, `/change-password`, `/change-email` | 3 per 10 s |
| `/request-password-reset`, `/send-verification-email` | 3 per 60 s |
| `/verify-email` | 5 per 60 s |
| `/callback` | 10 per 10 s |
| everything else | `RateLimitConfig` default (100 per 10 s) |

The client IP is the TCP peer address. **Behind a reverse proxy this is the proxy's address**, so all users would share one bucket. Authr does not read `X-Forwarded-For`. Run it where the real peer address is visible, or add your own limiting at the proxy. Counters are not shared across instances.

## Using the crates directly

The facade is optional:

- `authr_core` for the `Authr` builder, `Plugin` trait, `AuthrDatabase` and the crypto helpers.
- `authr_plugins` for the auth plugin and `create_pool`.
- `authr_oauth` for OAuth 2.0 / OIDC clients and provider traits without the rest of Authr.

## Development

```sh
cargo test --workspace            # SQLite, in memory
cargo run -p actix-sqlite         # example server on :8080
```

The minimum supported Rust version is 1.100 (edition 2024).

## Roadmap

Not implemented yet:

- Custom user fields without changing the built-in schema.
- More built-in OAuth/OIDC providers beyond Google.
- Adapters and examples for more web frameworks.
- Rate-limit storage shared across instances and trusted-proxy support.

## License

MIT. See [LICENSE](LICENSE).
