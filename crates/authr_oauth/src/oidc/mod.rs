//! OpenID Connect discovery and identity management.
//!
//! OpenID Connect extends OAuth 2.0 with an identity layer. This module
//! provides the functionality required to discover OIDC providers,
//! authenticate users, validate ID tokens, and initiate provider logout.
//!
//! # Main Components
//!
//! - [`OidcConfig`] defines the issuer and requested scopes for a provider.
//! - [`OidcClient`] performs discovery and handles OIDC authorization,
//!   token exchange, and logout URL construction.
//! - [`OidcMetadata`] contains the relevant metadata discovered from
//!   the provider.
//! - [`OidcClaims`] contains the normalized claims extracted from a
//!   validated ID token.
//! - [`OidcIdentity`] represents the authenticated identity and its
//!   associated tokens.
//!

mod claims;
mod client;
mod config;
mod error;
mod logout;
mod metadata;
mod types;

pub use claims::OidcClaims;
pub use client::OidcClient;
pub use config::OidcConfig;
pub use error::OidcError;
pub use logout::end_session_url;
pub use metadata::OidcMetadata;
pub use types::{OidcAuthorization, OidcIdentity};

/// ---- OpenID Connect types exposed for provider implementations and integrations.
pub use openidconnect::{IssuerUrl, Nonce, PostLogoutRedirectUrl, core::CoreIdToken};
