//! OAuth 2.0 and OpenID Connect integrations for Authr.
//!
//! This crate provides the protocols and provider abstractions used by
//! Authr to authenticate users through external identity providers.
//!
//! # Modules
//!
//! - [`oauth2`] provides OAuth 2.0 authorization, token exchange, token
//!   refresh, PKCE utilities, and provider integrations.
//! - [`oidc`] provides OpenID Connect discovery, ID token validation,
//!   identity extraction, and RP-initiated logout.
//!
//! # OAuth 2.0 and OpenID Connect
//!
//! OAuth 2.0 provides delegated authorization through access tokens.
//! OpenID Connect builds on OAuth 2.0 by introducing an identity layer,
//! including ID tokens and standardized identity claims.
//!
//! A provider can implement OAuth 2.0 without supporting OpenID Connect.
//! Providers that support OIDC expose their configuration through
//! [`oauth2::OAuthProvider::oidc_config`].
//!
//! # Provider Configuration
//!
//! Providers are registered through [`oauth2::SocialProviders`].
//! Authr uses this collection to initialize the corresponding OAuth 2.0
//! clients and, when configured, OpenID Connect clients.
//!
//! ```
//! use std::sync::Arc;
//!
//! use authr_oauth::oauth2::{GoogleProvider, OAuthProvider, SocialProviders};
//!
//! let google = Arc::new(GoogleProvider::new(
//!     "client-id",
//!     "client-secret",
//! ));
//!
//! let providers = SocialProviders::new(vec![
//!     google as Arc<dyn OAuthProvider>,
//! ]);
//! ```
//!

pub mod oauth2;
pub mod oidc;

pub use oauth2::*;
pub use oidc::*;
