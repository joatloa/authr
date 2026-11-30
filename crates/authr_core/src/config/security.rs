use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use chrono::Duration;

use crate::{config::DeleteAccountVerificationSender, error::AuthrCoreError};

#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub account: AccountConfig,
    pub delete_user: DeleteUserConfig,
    pub session: SessionConfig,
    pub rate_limit: RateLimitConfig,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            account: AccountConfig::default(),
            delete_user: DeleteUserConfig::default(),
            session: SessionConfig::default(),
            rate_limit: RateLimitConfig::default(),
        }
    }
}

impl SecurityConfig {
    pub fn validate(&self) -> Result<(), AuthrCoreError> {
        let invalid = |message| AuthrCoreError::InvalidConfiguration(message);

        // ----- Account deletion
        let delete_user = &self.delete_user;

        if delete_user.token_expires_in <= Duration::zero() {
            return Err(invalid("account deletion token lifetime must be positive"));
        }

        // ----- Sessions
        let session = &self.session;

        if session.expires_in < Duration::zero() {
            return Err(invalid("session lifetime cannot be negative"));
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

// -------------------- AccountConfig --------------------

#[derive(Debug, Clone)]
pub struct AccountConfig {
    /// Whether account linking is enabled.
    pub linking_enabled: bool,

    /// Whether accounts can be linked implicitly during sign-in.
    pub disable_implicit_linking: bool,

    /// Whether the existing local user's email must be verified
    /// before implicit linking can use a provider's verified email.
    pub require_local_email_verified: bool,

    /// Whether accounts with different email addresses can be linked.
    pub allow_different_emails: bool,

    /// Whether users can unlink their last authentication account.
    pub allow_unlinking_all: bool,

    /// Whether provider account information is refreshed during sign-in.
    pub update_account_on_sign_in: bool,

    /// Whether provider profile information is copied to the local user
    /// when linking an account.
    pub update_user_info_on_link: bool,

    /// Providers trusted for implicit account linking.
    pub trusted_providers: HashSet<String>,

    /// Whether OAuth tokens are encrypted before persistence.
    pub encrypt_oauth_tokens: bool,
}

impl Default for AccountConfig {
    fn default() -> Self {
        Self {
            linking_enabled: true,
            disable_implicit_linking: true,
            require_local_email_verified: true,
            allow_different_emails: false,
            allow_unlinking_all: false,
            update_account_on_sign_in: true,
            update_user_info_on_link: false,
            trusted_providers: HashSet::new(),
            encrypt_oauth_tokens: true,
        }
    }
}

// -------------------- DeleteUserConfig --------------------

#[derive(Debug, Clone)]
pub struct DeleteUserConfig {
    /// Whether users can delete their accounts.
    pub enabled: bool,

    /// Integration for sending account deletion verification emails.
    pub sender: Option<Arc<dyn DeleteAccountVerificationSender>>,

    /// Lifetime of account deletion verification tokens.
    pub token_expires_in: Duration,
}

impl Default for DeleteUserConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sender: None,
            token_expires_in: Duration::days(1),
        }
    }
}

// -------------------- SessionConfig --------------------

#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Default session lifetime.
    pub expires_in: Duration,

    /// How often a session can be refreshed.
    pub update_age: Duration,

    /// Whether session refresh is disabled.
    pub disable_refresh: bool,

    /// Age at which a session is considered fresh.
    pub fresh_age: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            expires_in: Duration::days(7),
            update_age: Duration::days(1),
            disable_refresh: false,
            fresh_age: Duration::minutes(5),
        }
    }
}

// -------------------- RateLimitConfig --------------------

#[derive(Debug, Clone)]
pub struct RateLimitRule {
    /// Rate-limit window.
    pub window: Duration,

    /// Maximum number of requests allowed in the window.
    pub max: u32,
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Whether rate limiting is enabled.
    pub enabled: bool,

    /// Default rate-limit window.
    pub window: Duration,

    /// Default maximum number of requests allowed in the window.
    pub max: u32,

    /// Custom rate limits keyed by request path.
    ///
    /// Paths are relative to the configured authentication base path.
    /// For example, `/sign-in/email`.
    pub custom_rules: HashMap<String, RateLimitRule>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window: Duration::seconds(10),
            max: 100,
            custom_rules: HashMap::new(),
        }
    }
}
