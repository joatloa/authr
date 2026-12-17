//! Global configuration for an Authr instance.
//!
//! [`AuthrConfig`] contains the application name, public URL policy, route
//! base path, the global secret used to derive cryptographic keys, and the
//! additional trusted browser origins. [`BaseUrl`], [`TrustedOrigins`], and
//! the rate-limit types are validated here or by [`Authr::build`](crate::Authr::build).

mod base_url;
mod rate_limit;
mod trusted_origin;

pub use base_url::BaseUrl;
pub use rate_limit::{RateLimitConfig, RateLimitRule};
pub use trusted_origin::TrustedOrigins;

// -------------------- Authr Config --------------------

use crate::AuthrError;

/// Global configuration shared by Authr and its plugins.
///
/// An `AuthrConfig` is supplied to [`Authr::config`](crate::Authr::config) and
/// validated during [`Authr::build`](crate::Authr::build). It is registered as
/// router application data so middleware and handlers can read it.
///
/// The derived `Debug` implementation includes the raw `secret`; do not log
/// or format an `AuthrConfig` in production diagnostics.
#[derive(Debug, Clone)]
pub struct AuthrConfig {
    // ----- General
    /// Human-readable application name.
    ///
    /// Must not be empty or whitespace-only. It is also used as the default
    /// OpenAPI document title for the router.
    pub app_name: String,

    /// Public URL or host policy used for generated links and origin checks.
    ///
    /// See [`BaseUrl`] for the difference between a fixed link and a list of
    /// allowed hosts.
    pub base_url: BaseUrl,

    /// Route prefix under which authentication endpoints are mounted.
    ///
    /// Must begin with `/`, must not contain `?`, `#`, `\`, or `//`, and must
    /// not end with `/` unless it is exactly `/`. An empty string is invalid.
    pub base_path: String,

    // ----- Cryptography
    /// Master secret from which all cryptographic subkeys are derived.
    ///
    /// Validation requires at least 32 bytes. Changing the secret changes the
    /// derived session, signing, and encryption keys: existing sessions become
    /// invalid and previously encrypted values cannot be decrypted. Keep it
    /// private and stable.
    pub secret: String,

    // ----- Security
    /// Additional origins trusted for browser requests and callback URLs.
    ///
    /// Origins configured through `base_url` are trusted automatically; this
    /// list extends that set. See [`TrustedOrigins`] for matching rules.
    pub trusted_origins: TrustedOrigins,
}

impl AuthrConfig {
    /// Checks whether an HTTP(S) origin is trusted by the configured base URL
    /// or the additional trusted-origin list.
    ///
    /// The value must be a strict origin: an `http` or `https` URL with a host,
    /// no credentials, path `/`, and no query or fragment. This method does
    /// not validate configuration first; invalid configured entries simply do
    /// not match.
    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        self.base_url.is_origin_allowed(origin) || self.trusted_origins.is_origin_allowed(origin)
    }

    /// Checks whether a callback URL is trusted.
    ///
    /// A value beginning with `/` is treated as a relative callback and is
    /// accepted only when [`TrustedOrigins::is_callback_allowed`] considers it
    /// a safe relative path (regardless of the configured origin list). Any
    /// other value must parse as an absolute URL whose origin is allowed by
    /// either `base_url` or `trusted_origins`. Paths and query parameters are
    /// permitted on absolute callback URLs; credentials are not.
    pub fn is_callback_allowed(&self, callback: &str) -> bool {
        if callback.starts_with('/') {
            return self.trusted_origins.is_callback_allowed(callback);
        }

        self.base_url.is_allowed(callback) || self.trusted_origins.is_callback_allowed(callback)
    }

    /// Validates every field of the global configuration.
    ///
    /// # Validation Rules
    ///
    /// - `app_name` must be non-empty after trimming;
    /// - `secret` must contain at least 32 bytes;
    /// - `base_path` must start with `/`, must not contain `?`, `#`, `\`, or
    ///   `//`, and must not end with `/` unless it is exactly `/`;
    /// - `base_url` must pass [`BaseUrl::validate`]; and
    /// - `trusted_origins` must pass [`TrustedOrigins::validate`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthrError::InvalidConfiguration`] containing a static
    /// description of the first rule that fails.
    pub fn validate(&self) -> Result<(), AuthrError> {
        let invalid = |message| AuthrError::InvalidConfiguration(message);

        // ----- General
        if self.app_name.trim().is_empty() {
            return Err(invalid("application name cannot be empty"));
        }

        if self.secret.as_bytes().len() < 32 {
            return Err(invalid("secret must be at least 32 bytes long"));
        }

        if !self.base_path.starts_with('/')
            || self.base_path.contains('?')
            || self.base_path.contains('#')
            || self.base_path.contains('\\')
            || self.base_path.contains("//")
            || (self.base_path.len() > 1 && self.base_path.ends_with('/'))
        {
            return Err(invalid("base path is invalid"));
        }

        // ----- Base Url
        self.base_url.validate().map_err(invalid)?;

        // ----- Trusted Origins
        self.trusted_origins.validate().map_err(invalid)?;

        Ok(())
    }
}
