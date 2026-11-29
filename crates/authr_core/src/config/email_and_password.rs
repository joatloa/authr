use std::sync::Arc;

use chrono::Duration;

use crate::config::PasswordResetSender;

#[derive(Debug, Clone)]
pub struct EmailAndPasswordConfig {
    /// Whether email and password authentication is enabled.
    pub enabled: bool,

    /// Whether new user registration is disabled.
    pub disable_sign_up: bool,

    /// Whether users must verify their email before signing in.
    pub require_email_verification: bool,

    /// Minimum password length.
    pub min_password_length: usize,

    /// Maximum password length.
    pub max_password_length: usize,

    /// Whether to automatically create a session after sign-up.
    pub auto_sign_in: bool,

    /// Lifetime of password reset tokens.
    pub reset_password_token_expires_in: Duration,

    /// Whether to revoke existing sessions after a password reset.
    pub revoke_sessions_on_password_reset: bool,

    /// Application integration for delivering password reset links.
    pub reset_password_sender: Option<Arc<dyn PasswordResetSender>>,
}

impl Default for EmailAndPasswordConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            disable_sign_up: false,
            require_email_verification: false,
            min_password_length: 8,
            max_password_length: 128,
            auto_sign_in: true,
            reset_password_token_expires_in: Duration::hours(1),
            revoke_sessions_on_password_reset: true,
            reset_password_sender: None,
        }
    }
}
