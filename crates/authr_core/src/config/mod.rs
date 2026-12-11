mod authentication;
mod base_url;
mod integrations;
mod security;
mod trusted_origin;

pub use authentication::*;
pub use base_url::*;
pub use integrations::*;
pub use security::*;
pub use trusted_origin::*;

// -------------------- Authr Config --------------------

use authr_oauth::SocialProviders;

use crate::error::AuthrCoreError;

pub struct AuthrConfig {
    // ----- General
    pub app_name: String,
    pub base_url: BaseUrl,
    pub base_path: String,
    pub trusted_origins: TrustedOrigins,

    // ----- Cryptography
    pub secret: String,

    // ----- Authentication
    pub authentication: AuthenticationConfig,
    pub social_providers: SocialProviders,

    // ----- Security
    pub security: SecurityConfig,
}

impl AuthrConfig {
    pub fn new(
        app_name: impl Into<String>,
        base_url: impl Into<BaseUrl>,
        secret: impl Into<String>,
    ) -> Self {
        Self {
            app_name: app_name.into(),
            base_url: base_url.into(),
            base_path: "/api/auth".into(),
            trusted_origins: TrustedOrigins::default(),

            secret: secret.into(),

            authentication: AuthenticationConfig::default(),
            social_providers: SocialProviders::default(),

            security: SecurityConfig::default(),
        }
    }
    pub fn validate(&self) -> Result<(), AuthrCoreError> {
        let invalid = |message| AuthrCoreError::InvalidConfiguration(message);

        // ----- General
        if self.app_name.trim().is_empty() {
            return Err(invalid("application name cannot be empty"));
        }

        if self.secret.len() < 32 {
            return Err(invalid("secret must contain at least 32 bytes"));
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

        // ----- Authentication
        self.authentication.validate()?;

        // ----- General
        self.security.validate()?;

        // ----- Trusted providers
        if self
            .security
            .account
            .trusted_providers
            .iter()
            .any(|id| id.trim().is_empty())
        {
            return Err(invalid("trusted provider identifiers cannot be empty"));
        }

        Ok(())
    }

    /// Checks whether an HTTP(S) origin is trusted.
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
}
