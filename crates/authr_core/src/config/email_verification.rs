use std::sync::Arc;

use chrono::Duration;

use crate::config::EmailVerificationSender;

#[derive(Debug, Clone)]
pub struct EmailVerificationConfig {
    /// Wether email verification is enabled
    pub enabled: bool,

    /// Whether to send a verification email after registration.
    pub send_on_sign_up: bool,

    /// Whether to send a verification email during sign-in
    /// when the user's email is not verified.
    pub send_on_sign_in: bool,

    /// Whether to automatically create a session after verification.
    pub auto_sign_in: bool,

    /// Lifetime of email verification tokens.
    pub expires_in: Duration,

    /// Application integration for delivering verification emails.
    pub sender: Option<Arc<dyn EmailVerificationSender>>,
}

impl Default for EmailVerificationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            send_on_sign_up: true,
            send_on_sign_in: false,
            auto_sign_in: false,
            expires_in: Duration::hours(1),
            sender: None,
        }
    }
}
