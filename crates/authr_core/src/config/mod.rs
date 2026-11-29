mod account;
mod base_url;
mod email_and_password;
mod email_verification;
mod integrations;
mod rate_limit;
mod session;
mod user;

pub use account::*;
pub use base_url::*;
pub use email_and_password::*;
pub use email_verification::*;
pub use integrations::*;
pub use rate_limit::*;
pub use session::*;
pub use user::*;

// -------------------- Authr Config --------------------
use std::{collections::HashSet, sync::Arc};

use chrono::Duration;

use authr_oauth::SocialProviders;

use crate::error::AuthrCoreError;

pub struct AuthrConfig {
    // ----- General
    pub app_name: String,
    pub base_url: BaseUrl,
    pub base_path: String,

    // ----- Crypto
    pub secret: String,

    // ----- Authentication Methods
    pub email_and_password: EmailAndPasswordConfig,
    pub social_providers: SocialProviders,

    // ----- Authentication Features
    pub email_verification: EmailVerificationConfig,
    pub session: SessionConfig,
    pub account: AccountConfig,
    pub user: UserConfig,

    // ----- Security and Infrastructure
    pub rate_limit: RateLimitConfig,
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

            secret: secret.into(),

            email_and_password: EmailAndPasswordConfig::default(),
            social_providers: SocialProviders::new(std::iter::empty::<
                Arc<dyn authr_oauth::OAuthProvider>,
            >()),

            email_verification: EmailVerificationConfig::default(),
            session: SessionConfig::default(),
            account: AccountConfig::default(),
            user: UserConfig::default(),

            rate_limit: RateLimitConfig::default(),
        }
    }
    pub fn validate(&self) -> Result<(), AuthrCoreError> {
        let invalid = |message| AuthrCoreError::InvalidConfiguration(message);

        // ----- General
        if self.app_name.trim().is_empty() {
            return Err(invalid("application name cannot be empty"));
        }

        if self.secret.as_bytes().len() < 32 {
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

        self.base_url.validate().map_err(invalid)?;

        // ----- Passwords
        let password = &self.email_and_password;

        if password.min_password_length == 0 {
            return Err(invalid("minimum password length must be greater than zero"));
        }

        if password.max_password_length < password.min_password_length {
            return Err(invalid(
                "maximum password length cannot be smaller than minimum password length",
            ));
        }

        if password.reset_password_token_expires_in <= Duration::zero() {
            return Err(invalid("password reset token lifetime must be positive"));
        }

        // ----- Email verification
        let verification = &self.email_verification;

        if password.enabled && password.require_email_verification && !verification.enabled {
            return Err(invalid(
                "email verification must be enabled when required for password sign-in",
            ));
        }

        if verification.expires_in <= Duration::zero() {
            return Err(invalid(
                "email verification token lifetime must be positive",
            ));
        }

        if verification.enabled
            && (verification.send_on_sign_up || verification.send_on_sign_in)
            && verification.sender.is_none()
        {
            return Err(invalid(
                "email verification sender is required when verification emails are enabled",
            ));
        }

        // TODO: Uncomment after implementing email change
        // ----- Email changes
        // if self.user.change_email_enabled
        //     && !self.user.update_email_without_verification
        //     && self.user.change_email_sender.is_none()
        // {
        //     return Err(invalid(
        //         "change email sender is required when email changes require verification",
        //     ));
        // }

        // ----- Account deletion
        if self.user.delete_token_expires_in <= Duration::zero() {
            return Err(invalid("account deletion token lifetime must be positive"));
        }

        // ----- Sessions
        let session = &self.session;

        if session.expires_in < Duration::zero() {
            return Err(invalid("session lifetime must be positive"));
        }

        if session.update_age < Duration::zero() {
            return Err(invalid("session update age cannot be negative"));
        }

        if session.fresh_age < Duration::zero() {
            return Err(invalid("session fresh age cannot be negative"));
        }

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

        // ----- Custom rate limits
        let mut normalized_paths = HashSet::new();

        for (path, rule) in &self.rate_limit.custom_rules {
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

        // ----- Trusted providers
        if self
            .account
            .trusted_providers
            .iter()
            .any(|id| id.trim().is_empty())
        {
            return Err(invalid("trusted provider identifiers cannot be empty"));
        }

        Ok(())
    }
}
