mod authentication;
mod integrations;
mod security;

pub use authentication::*;
pub use integrations::*;
pub use security::*;

// -------------------- Auth Plugin Config --------------------

use authr_oauth::SocialProviders;

/// Configuration owned by the authentication plugin.
///
/// Global settings such as the base URL, base path, trusted origins, and
/// application secret belong to `AuthrConfig` and are supplied separately.
#[derive(Debug, Clone, Default)]
pub struct AuthPluginConfig {
    pub authentication: AuthenticationConfig,
    pub social_providers: SocialProviders,
    pub security: SecurityConfig,
}

impl AuthPluginConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.authentication
            .validate()
            .map_err(|error| match error {
                authr_core::error::AuthrError::InvalidConfiguration(message) => message,
                _ => "invalid authentication settings",
            })?;

        self.security.validate().map_err(|error| match error {
            authr_core::error::AuthrError::InvalidConfiguration(message) => message,
            _ => "invalid security settings",
        })?;

        if self
            .security
            .account
            .trusted_providers
            .iter()
            .any(|provider| provider.trim().is_empty())
        {
            return Err("trusted provider identifiers cannot be empty");
        }

        Ok(())
    }
}
