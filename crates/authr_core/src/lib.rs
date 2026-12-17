#![warn(missing_docs)]

//! Core infrastructure and extension points for Authr.
//!
//! This crate supplies the building blocks used to assemble an Authr HTTP
//! router: a typed builder, validated global configuration, a shared resource
//! wrapper, a database schema registry, cryptographic helpers, security
//! middleware, and the contract for extensions that add routes and resources.
//! It deliberately does not implement application authentication flows itself;
//! those live in independent extension crates.
//!
//! The crate is built around [`Authr`], which combines an [`AuthrConfig`], a
//! shared connection-pool value wrapped in [`AuthrPool`], a
//! [`RateLimitConfig`](config::RateLimitConfig), and any number of
//! [`Plugin`] values into a [`uniroute::Router`]. Most applications use the
//! `authr` facade crate, which re-exports this crate as `authr::core`, rather
//! than depending on `authr_core` directly. Direct use is useful for building
//! a custom facade, an extension, or tests for these lower-level APIs.
//!
//! # Modules
//!
//! - [`authr`] contains the [`Authr`] builder and its initialization pipeline.
//! - [`config`] defines [`AuthrConfig`], [`BaseUrl`](config::BaseUrl),
//!   [`TrustedOrigins`](config::TrustedOrigins), and rate-limit configuration.
//! - [`crypto`] provides the configurable [`AuthrCrypto`](crypto::AuthrCrypto)
//!   provider, default Argon2id password hashing, HMAC token hashing,
//!   authenticated encryption, and random token generation.
//! - [`error`] defines [`AuthrError`], the error type returned while building
//!   and initializing an Authr router.
//! - [`middleware`] provides CSRF/origin protection, request-origin resolution,
//!   and in-memory rate limiting for invocation on a Uniroute router.
//! - [`plugin`] defines the [`Plugin`] trait and [`PluginContext`] supplied
//!   during initialization.
//! - [`pool`] wraps shared application resources in [`AuthrPool`] and defines
//!   the logical database schema registry.
//!
//! # Initialization Pipeline
//!
//! [`Authr::build`] runs a deterministic sequence of steps:
//!
//! 1. Validate the required global [`AuthrConfig`] and the optional
//!    `RateLimitConfig` (defaulting to [`RateLimitConfig::default`](config::RateLimitConfig::default)).
//! 2. Require a shared pool and derive the [`AuthrPool`], including the
//!    [`AuthrCrypto`](crypto::AuthrCrypto) provider configured from the
//!    application secret and any atomic cryptographic pairs on the builder.
//! 3. Reject duplicate plugin identifiers.
//! 4. Call [`Plugin::register_schema`] for every plugin in registration order,
//!    before any plugin is initialized. Each contribution is rolled back if
//!    that plugin returns an error.
//! 5. Create a Uniroute router with the shared values registered as
//!    application data, the configured OpenAPI title, the built-in security
//!    middleware, and an error hook that converts pipeline errors into JSON or
//!    empty responses.
//! 6. Call [`Plugin::initialize`] for each plugin in registration order,
//!    passing a borrow of the configuration, the shared pool, and the mutable
//!    router.
//!
//! The returned router is not served by this crate. The application decides
//! how to mount it using a Uniroute server adapter.
//!
//! # Example
//!
//! Construct and inspect the builder without running a server. This example
//! only defines the asynchronous construction function; it does not connect
//! to a database or execute any plugin code.
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use authr_core::{Authr, AuthrConfig, config::BaseUrl};
//!
//! struct ApplicationPool;
//!
//! async fn build_router(
//!     pool: Arc<ApplicationPool>,
//! ) -> Result<(), authr_core::AuthrError> {
//!     let router = Authr::new()
//!         .config(AuthrConfig {
//!             app_name: "Example Service".into(),
//!             base_url: BaseUrl::from("https://api.example.com"),
//!             base_path: "/api/auth".into(),
//!             secret: "replace-with-at-least-32-random-bytes".into(),
//!             trusted_origins: Default::default(),
//!         })
//!         .rate_limit(Default::default())
//!         .database(pool)
//!         .build()
//!         .await?;
//!
//!     let _: uniroute::Router = router;
//!     Ok(())
//! }
//! ```
//!
//! # Security Notes
//!
//! The global secret is used by [`crypto::AuthrCrypto`] to derive separate
//! session-token, verification-identifier, and encryption keys with
//! HKDF-SHA256. Keep it private and stable: changing it invalidates stored
//! token hashes and prevents previously encrypted values from being decrypted
//! unless custom cryptographic pairs are configured.
//! Cryptographic operation pairs can be configured with
//! [`Authr::crypto`] using [`AuthrCryptoConfig`](crypto::AuthrCryptoConfig);
//! each pair can be replaced independently, and replacing a pair does not
//! migrate stored data, so custom verifiers and decryptors must remain
//! compatible with existing records or a migration must be performed.
//! [`AuthrPool`] and [`crypto::AuthrCrypto`] redact key material in their
//! `Debug` output, but [`AuthrConfig`] derives `Debug` and therefore exposes
//! its `secret` field if formatted.
//!
//! Rate limiting is process-local and keyed by the TCP peer address; the
//! middleware does not trust forwarded client-IP headers. CSRF protection
//! validates browser requests against the configured origins but allows
//! requests with no browser context (no cookies, Fetch Metadata, `Origin`, or
//! `Referer` headers) to reach the router unchanged.

pub mod authr;
pub mod config;
pub mod crypto;
pub mod error;
pub mod middleware;
pub mod plugin;
pub mod pool;

pub use authr::Authr;
pub use config::AuthrConfig;
pub use error::AuthrError;
pub use plugin::{Plugin, PluginContext};
pub use pool::AuthrPool;
