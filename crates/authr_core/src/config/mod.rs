mod base_url;
mod rate_limit;
mod trusted_origin;

use std::collections::HashSet;

pub use base_url::BaseUrl;
use chrono::Duration;
pub use rate_limit::{RateLimitConfig, RateLimitRule};
pub use trusted_origin::TrustedOrigins;

use crate::AuthrError;

#[derive(Debug, Clone)]
pub struct AuthrConfig {
    // ----- General
    pub app_name: String,

    pub base_url: BaseUrl,
    pub base_path: String,

    // ----- Cryptography
    pub secret: String,

    // ----- Security
    pub rate_limit: RateLimitConfig,
    pub trusted_origins: TrustedOrigins,
}

impl AuthrConfig {
    /// Checks whether an HTTP(S) origin is trusted by the configured base URL
    /// or the additional trusted-origin list.
    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        self.base_url.is_origin_allowed(origin) || self.trusted_origins.is_origin_allowed(origin)
    }

    /// Checks whether a callback URL is trusted.
    pub fn is_callback_allowed(&self, callback: &str) -> bool {
        if callback.starts_with('/') {
            return self.trusted_origins.is_callback_allowed(callback);
        }

        self.base_url.is_allowed(callback) || self.trusted_origins.is_callback_allowed(callback)
    }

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

        // ----- Rate limiting
        let rate_limit = &self.rate_limit;

        if rate_limit.enabled {
            if rate_limit.window <= Duration::zero() {
                return Err(invalid("rate limit window must be positive"));
            }

            if rate_limit.max == 0 {
                return Err(invalid("rate limit maximum must be greater than zero"));
            }
        }

        // Custom rate limits
        let mut normalized_paths = HashSet::new();

        for (path, rule) in &rate_limit.custom_rules {
            if !path.starts_with('/')
                || path.contains('?')
                || path.contains('#')
                || path.contains("//")
            {
                return Err(invalid(
                    "custom rate-limit paths must be absolute URL paths without query strings or fragments",
                ));
            }

            let normalized_path = path.trim_end_matches('/');

            if normalized_path.is_empty() || !normalized_paths.insert(normalized_path) {
                return Err(invalid(
                    "custom rate-limit paths must be unique after normalization",
                ));
            }

            if rule.window <= Duration::zero() {
                return Err(invalid("custom rate-limit windows must be positive"));
            }

            if rule.max == 0 {
                return Err(invalid(
                    "custom rate-limit maximums must be greater than zero",
                ));
            }
        }

        Ok(())
    }
}
