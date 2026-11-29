//! OAuth 2.0 authorization and provider integrations.
//!
//! This module contains the abstractions and clients used to authenticate
//! users through OAuth 2.0 providers.
//!
//! # Main Components
//!
//! - [`OAuthProvider`] defines the configuration and provider-specific
//!   operations required by an OAuth integration.
//! - [`OAuth2Client`] handles authorization URL construction, code
//!   exchange, token refresh, and user information retrieval.
//! - [`SocialProviders`] stores the providers configured by an application.
//! - [`ProviderUser`] represents a normalized user profile returned by
//!   a provider.
//!
//! # Authorization Flow
//!
//! The authorization-code flow is implemented with PKCE:
//!
//! 1. Generate a PKCE challenge and verifier using [`generate_pkce_pair`].
//! 2. Build an authorization URL using [`OAuth2Client::authorization_url`].
//! 3. Persist the state and verifier for the callback.
//! 4. Exchange the authorization code using [`OAuth2Client::exchange_code`].
//! 5. Retrieve the provider's user profile using
//!    [`OAuth2Client::get_user_info`].
//!
//! # Provider Implementations
//!
//! Built-in integrations are available through [`providers`].
//! Applications can also implement [`OAuthProvider`] to integrate
//! additional providers.

mod client;
mod error;
mod provider;
pub mod providers;
mod types;
mod utils;

pub use client::OAuth2Client;
pub use error::OAuthError;
pub use provider::OAuthProvider;
pub use providers::{SocialProviders, *};
pub use types::{OAuthLinkTransaction, OAuthTransaction, ProviderUser};
pub use utils::generate_pkce_pair;

/// ----- OAuth 2.0 types exposed for provider implementations and integrations.
pub use oauth2::{
    AccessToken, AuthUrl, CsrfToken, PkceCodeChallenge, PkceCodeVerifier, RefreshToken, Scope,
    TokenResponse, TokenUrl, basic::BasicTokenResponse,
};
