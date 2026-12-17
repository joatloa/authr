# Authr

**Plugin-based authentication for Rust web applications.**

Authr provides authentication and account management as a set of HTTP routes that you mount into your own server. It is framework-agnostic through [Uniroute](https://crates.io/crates/uniroute) and supports MySQL, PostgreSQL, and SQLite through [SQLx](https://crates.io/crates/sqlx).

## Contents

- [Why Authr?](#why-authr)
- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Custom cryptography](#custom-cryptography)
- [Sending email](#sending-email)
- [Social providers](#social-providers)
- [HTTP endpoints](#http-endpoints)
- [Rate limiting](#rate-limiting)
- [Extensibility](#extensibility)
- [License](#license)

## Why Authr?

Authentication involves security-sensitive flows such as credential verification, session management, account recovery, and social sign-in. Implementing these independently means maintaining their security and consistency across an application.

Authr provides these capabilities as reusable HTTP routes without taking ownership of your server or database layer. It uses [Uniroute](https://crates.io/crates/uniroute) for framework-independent routing and [SQLx](https://crates.io/crates/sqlx) for database access, allowing applications to integrate authentication without adopting a specific web framework or database.

## Features

**Authentication**

- Email and password sign-up and sign-in with Argon2id password hashing (19 MiB of memory, two iterations, one lane) and configurable password length limits.
- Email verification, password reset, email change, and account deletion, with token lifetimes and email delivery supplied through trait implementations.
- Social sign-in using the OAuth 2.0 authorization-code flow with PKCE and OpenID Connect discovery and ID-token validation.
- Sign-in attempts against unknown users and unknown credentials still run a password hash, so response time does not reveal whether an account exists.

**Accounts and sessions**

- Update profile, change email, change or set a password, and delete the account immediately or after an emailed confirmation.
- Link and unlink social accounts according to configurable account-linking and trusted-provider policy.
- List linked accounts, read provider information, and fetch or refresh provider access tokens.
- Cookie-based sessions named `authr_session` with configurable lifetime, rolling refresh, and a freshness window for sensitive operations.
- List sessions and revoke one, all, or all other sessions.

**Security**

- Session tokens are stored only as HMAC-SHA256 hashes, and verification identifiers are hashed with a separate signing key.
- OAuth access, refresh, and ID tokens are encrypted at rest with ChaCha20-Poly1305. Session, signing, and encryption keys are derived from the application secret with HKDF-SHA256.
- All cryptographic operations are routed through a configurable `AuthrCrypto` provider, configured through `Authr::crypto` with atomic closure pairs for password hashing/verification, token/identifier hashing/verification, and encryption/decryption.
- CSRF protection rejects cross-site unsafe requests that carry browser context (cookies, Fetch Metadata, or `Origin`/`Referer` headers) unless their origin is trusted.
- Callback URLs are validated against the base URL and trusted origins.
- Built-in in-memory rate limiting for authentication paths, with per-path override rules.
- Session cookies are `HttpOnly`, `Secure`, and `SameSite=Lax`, with path `/`.

**Database**

- MySQL, PostgreSQL, and SQLite, selected with Cargo features.
- Embedded SQLx migrations run automatically when a plugin initializes.

## Architecture

Authr is split into a facade, a core infrastructure crate, an authentication plugin, and a standalone OAuth/OIDC crate:

| Crate | Responsibility |
| --- | --- |
| [`authr`](crates/authr/README.md) | Facade. Re-exports the other crates and selects the database backend through Cargo features (`sqlite` by default; `postgres`, `mysql`; optional `oauth`). |
| [`authr_core`](crates/authr_core/README.md) | The `Authr<P>` builder, global configuration, `Plugin<P>` trait, `AuthrStore<P>`, schema registry, cryptographic helpers, CSRF/origin middleware, and rate limiting. |
| [`authr_plugins`](crates/authr_plugins/README.md) | The `auth` plugin: route handlers, session and account logic, SQLx persistence, schema contributions, and migrations. |
| [`authr_oauth`](crates/authr_oauth/README.md) | OAuth 2.0 and OpenID Connect clients, PKCE, provider abstractions, and the built-in Google provider. Also usable on its own. |

## Installation

Authr uses Rust 2024 edition and requires Rust 1.100 or newer.

```toml
[dependencies]
authr = "0.1"   # SQLite by default
```

Choose another backend by disabling default features and enabling the backend you use:

```toml
# PostgreSQL
authr = { version = "0.1", default-features = false, features = ["postgres"] }

# MySQL / MariaDB
authr = { version = "0.1", default-features = false, features = ["mysql"] }

# Enable OAuth/OIDC re-export in addition to a backend
authr = { version = "0.1", features = ["oauth"] }
```

You can enable more than one backend feature. The SQLx pool you create selects the actual backend. Enable the `oauth` feature to re-export `authr_oauth` as `authr::oauth`.

Authr produces a Uniroute router, so your application also needs a Uniroute adapter for its server framework. For Actix Web, add `actix-web` and `uniroute` with the `actix` feature; the example below shows the integration.

## Quick start

This hosts Authr's router inside Actix Web. A complete, runnable version is in [`examples/actix-sqlite`](examples/actix-sqlite).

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
            trusted_origins: ["http://localhost:3000"].into_iter().collect(),
        })
        .rate_limit(RateLimitConfig::default())
        .store(Arc::new(pool))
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

## Configuration

Authr configuration is organized into three levels:

- **Global configuration:** Application-wide settings and security constraints.
- **Builder configuration:** Shared infrastructure and behavior.
- **Plugin configuration:** Feature-specific settings and policies exposed by individual plugins.

Each plugin manages its own configuration, allowing additional plugins to introduce settings without expanding the global configuration.

Configuration is validated during initialization to ensure that required settings and security constraints are satisfied.

Keep your application secret stable and private. Changing it invalidates existing sessions and prevents previously encrypted values from being decrypted.

### Custom cryptography

Authr routes every internal password hash and verification (including dummy hashing on failed sign-in), session-token hash and verification, verification-identifier hash and verification, and encryption/decryption call through a shared `AuthrCrypto` provider. By default it uses Argon2id for passwords, HMAC-SHA256 with HKDF-derived subkeys for token and identifier hashing, and ChaCha20-Poly1305 in the `enc:v1:` format for encryption.

Configure overrides through the single `Authr::crypto` builder method using `AuthrCryptoConfig`. Each operation with an inverse is configured as an **atomic closure pair**; both closures are required arguments, pairs can never be half-customized, each pair is independently optional, and omitted or replaced pairs use the defaults. Password closures are asynchronous; the other pairs are synchronous. All closures must be `Send + Sync + 'static` and are shared by cloned routers and async handlers.

```rust
use authr::core::{
    Authr,
    crypto::{AuthrCryptoConfig, AuthrCryptoError},
};

let router = Authr::new()
    .config(config)
    .store(pool)
    .crypto(
        AuthrCryptoConfig::new()
            // Password hashing and verification (async).
            .password(
                |password: String| async move {
                    // Replace with your password hashing implementation.
                    Ok::<_, AuthrCryptoError>(format!("custom-password:{password}"))
                },
                |password: String, hash: String| async move {
                    // Replace with your password verification implementation.
                    Ok(hash == format!("custom-password:{password}"))
                },
            )
            // Session-token hashing and verification (sync; deterministic hasher).
            .session_token(
                |token| Ok(format!("custom-session:{token}")),
                |token, hash| Ok(hash == format!("custom-session:{token}")),
            )
            // Verification-identifier hashing and verification (sync; deterministic hasher).
            .verification_identifier(
                |identifier| Ok(format!("custom-identifier:{identifier}")),
                |identifier, hash| Ok(hash == format!("custom-identifier:{identifier}")),
            )
            // Encryption and decryption (sync).
            .encryption(
                |plaintext| Ok(format!("custom-cipher:{plaintext}")),
                |ciphertext| {
                    ciphertext
                        .strip_prefix("custom-cipher:")
                        .map(str::to_owned)
                        .ok_or(AuthrCryptoError::InvalidCiphertext)
                },
            ),
    )
    .plugin(plugin)
    .build()
    .await?;
```

The formats above are illustrative—use a real cryptographic implementation. Any omitted pair keeps its default.

**Compatibility warnings**

- **Stored password hashes:** existing Argon2id hashes remain verifiable while the default password pair is used. Switching to a custom hasher does not rewrite stored hashes; configure a verifier that accepts old and new formats (or migrate records). The custom hasher's output must be accepted by its paired verifier.
- **Stored encrypted values:** existing `enc:v1:` ciphertexts (OAuth tokens and verification values) remain decryptable while the same application secret and default encryption pair are used. Changing the encryptor or secret affects stored data; a custom decryptor must understand existing records or they must be migrated. The custom encryptor's output must be accepted by its paired decryptor.
- **Stored token and identifier hashes:** changing the hasher or application secret invalidates existing stored session tokens and verification identifiers. A custom verifier must accept the stored hash format or those records must be migrated; the hasher must be deterministic and match its verifier.
- **Key handling:** `AuthrCrypto` derives separate session-token, verification-identifier, and encryption subkeys from the application secret with HKDF-SHA256 for the default pairs, and `AuthrStore::crypto()` exposes the active provider. Keep the application secret private and stable.

See the `authr_core::crypto` documentation for the complete API and error semantics.

### Sending email

Authr never sends email itself. Implement the traits you need and pass them in as `Arc<dyn ...>`:

- `EmailVerificationSender` for verification emails;
- `PasswordResetSender` for reset links;
- `ChangeEmailSender` for email-change confirmation;
- `DeleteAccountVerificationSender` for account deletion confirmation.

The traits live in `authr::plugins::auth::config`. [`examples/actix-sqlite/src/email_sender.rs`](examples/actix-sqlite/src/email_sender.rs) shows a console implementation that prints the links, and [`examples/actix-sqlite/src/main.rs`](examples/actix-sqlite/src/main.rs) wires it into `AuthPluginConfig`.

### Social providers

Google is built in. Enable the facade's `oauth` feature and configure providers on `AuthPluginConfig`:

```rust
use std::sync::Arc;

use authr::{
    oauth::{GoogleProvider, OAuthProvider, SocialProviders},
    plugins::auth::AuthPluginConfig,
};

let mut config = AuthPluginConfig::default();
config.social_providers = SocialProviders::new([
    Arc::new(GoogleProvider::new("client-id", "client-secret")) as Arc<dyn OAuthProvider>,
]);
```

Implement `OAuthProvider` for any other provider: it defines endpoints, scopes, client credentials, user-info mapping, and optionally an `OidcConfig`.

Authr's social sign-in uses the authorization-code flow with PKCE, and binds the OAuth state to the browser session so callbacks are verified and single-use.

If a provider supplies an `OidcConfig`, Authr runs OIDC discovery for it **when the plugin starts**, so startup fails if the issuer is unreachable. Provider IDs must be unique; if duplicate IDs are supplied to `SocialProviders`, the last provider wins.

Account-linking behavior, including trusted providers for implicit linking, is controlled under `AuthPluginConfig::security.account`.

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

## Rate limiting

Limits are per client IP and route, and are kept in memory in a single process. Built-in rules, which a matching custom rule overrides:

| Routes | Limit |
| --- | --- |
| `/sign-in`, `/sign-up`, `/change-password`, `/change-email` | 3 per 10 s |
| `/request-password-reset`, `/send-verification-email` | 3 per 60 s |
| `/verify-email` | 5 per 60 s |
| `/callback` | 10 per 10 s |
| everything else | `RateLimitConfig` default (100 per 10 s) |

Built-in matching uses path prefixes on slash boundaries. The limiter also includes legacy prefixes `/forget-password`, `/email-otp/send-verification-otp`, and `/email-otp/request-password-reset` in the 3-per-60-second rule.

Custom rules are keyed by paths relative to `base_path`; the longest normalized matching rule wins. Config validation requires custom paths to be absolute, unique after trimming trailing slashes, and free of query strings, fragments, or `//`, with positive windows and non-zero maxima.

Requests over a limit receive `429 Too Many Requests` with a `Retry-After` header in whole seconds.

The client IP is the TCP peer address. **Behind a reverse proxy this is the proxy's address**, so all users would share one bucket. Authr does not read `X-Forwarded-For`. Run it where the real peer address is visible, or add your own limiting at the proxy.

Counters are not shared across instances. When no peer address is available, requests for a route share a fallback bucket and a warning is logged once per process.

## Extensibility

Authr can be extended by implementing the `Plugin<P>` trait in `authr_core`. Here, `P` is the application's connection-pool type; `authr_core` imposes no database-driver trait on it, and plugins decide which pool operations they require.

The trait is defined with `#[async_trait]`, so add the `async-trait` crate to your dependencies to implement it.

```rust
use std::error::Error;

use async_trait::async_trait;
use authr::core::{
    Plugin, PluginContext,
    store::{AuthrDatabaseSchema, SchemaError},
};

struct AuditPlugin;

#[async_trait]
impl<P> Plugin<P> for AuditPlugin
where
    P: Send + Sync + 'static,
{
    fn identifier(&self) -> &'static str {
        "audit"
    }

    fn register_schema(&self, schema: &mut AuthrDatabaseSchema) -> Result<(), SchemaError> {
        // Optional: add or extend logical entities before any plugin initializes.
        let _ = schema;
        Ok(())
    }

    async fn initialize(
        &self,
        context: PluginContext<'_, P>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        // Inspect context.config, context.store, and register routes or
        // middleware on context.router during this phase.
        let _ = (&context.store, &context.router);
        Ok(())
    }
}
```

Register it in the builder chain with `.plugin(AuditPlugin)` (after any plugin whose schema it extends).

The plugin contract has three phases:

- **`identifier`** returns a unique static identifier. Duplicate identifiers fail `Authr::build` with `AuthrError::DuplicatePlugin`.
- **`register_schema`** contributes logical entities and fields to the shared `AuthrDatabaseSchema`. It runs for every plugin, in registration order, before any plugin initializes, and its changes are rolled back if it returns an error. It describes expected structure only; it must not run migrations or touch the database. Entity names and table names must be unique, as must logical field names and database columns within an entity.
- **`initialize`** runs in registration order after schema registration. It receives `PluginContext` with the validated `AuthrConfig`, the shared `AuthrStore` (connection pool, cryptographic provider, schema registry, and extensions), and the mutable Uniroute `Router`. This is where the auth plugin runs migrations and registers endpoints and its plugin context.

Plugin errors are wrapped in `AuthrError::SchemaRegistration` or `AuthrError::PluginInitialization`. A failing plugin aborts initialization; the router is dropped.

## License

MIT. See [LICENSE](LICENSE).
