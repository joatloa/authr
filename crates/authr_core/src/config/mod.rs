mod base_url;
mod rate_limit;
mod trusted_origin;

pub use base_url::BaseUrl;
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

        Ok(())
    }
}
