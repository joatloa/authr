use std::sync::Arc;

use chrono::Duration;

use crate::{
    config::{ChangeEmailSender, EmailVerificationSender, PasswordResetSender},
    error::AuthrCoreError,
};

#[derive(Debug, Clone)]
pub struct AuthenticationConfig {
    pub email_and_password: EmailAndPasswordConfig,
    pub email_verification: EmailVerificationConfig,
    pub password_reset: PasswordResetConfig,
    pub email_change: EmailChangeConfig,
}

impl Default for AuthenticationConfig {
    fn default() -> Self {
        Self {
            email_and_password: EmailAndPasswordConfig::default(),
            email_verification: EmailVerificationConfig::default(),
            password_reset: PasswordResetConfig::default(),
            email_change: EmailChangeConfig::default(),
        }
    }
}

impl AuthenticationConfig {
    pub fn validate(&self) -> Result<(), AuthrCoreError> {
        let invalid = |message| AuthrCoreError::InvalidConfiguration(message);

        // ----- Email and password
        let email_and_password_config = &self.email_and_password;

        if email_and_password_config.min_password_length == 0 {
            return Err(invalid("minimum password length must be greater than zero"));
        }

        if email_and_password_config.max_password_length
            < email_and_password_config.min_password_length
        {
            return Err(invalid(
                "maximum password length cannot be smaller than minimum password length",
            ));
        }

        // ----- Password reset
        let password_reset_config = &self.password_reset;

        if password_reset_config.expires_in <= Duration::zero() {
            return Err(invalid("password reset token lifetime must be positive"));
        }

        // ----- Email verification
        let email_verification_config = &self.email_verification;

        if email_and_password_config.enabled
            && email_and_password_config.require_email_verification
            && !email_verification_config.enabled
        {
            return Err(invalid(
                "email verification must be enabled when required for password sign-in",
            ));
        }

        if email_verification_config.expires_in <= Duration::zero() {
            return Err(invalid(
                "email verification token lifetime must be positive",
            ));
        }

        if email_verification_config.enabled
            && (email_verification_config.send_on_sign_up
                || email_verification_config.send_on_sign_in)
            && email_verification_config.sender.is_none()
        {
            return Err(invalid(
                "email verification sender is required when verification emails are enabled",
            ));
        }

        // ----- Email change
        let email_change_config = &self.email_change;

        if email_change_config.enabled && !email_verification_config.enabled {
            return Err(invalid(
                "email verification must be enabled when email changes are enabled",
            ));
        }

        Ok(())
    }
}

// -------------------- EmailAndPasswordConfig --------------------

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
        }
    }
}

// -------------------- EmailVerificationConfig --------------------

#[derive(Debug, Clone)]
pub struct EmailVerificationConfig {
    /// Whether email verification is enabled.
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

// -------------------- PasswordResetConfig --------------------

#[derive(Debug, Clone)]
pub struct PasswordResetConfig {
    /// Whether password reset is enabled.
    pub enabled: bool,

    /// Lifetime of password reset tokens.
    pub expires_in: Duration,

    /// Whether to revoke existing sessions after a password reset.
    pub revoke_sessions: bool,

    /// Application integration for delivering password reset links.
    pub sender: Option<Arc<dyn PasswordResetSender>>,
}

impl Default for PasswordResetConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            expires_in: Duration::hours(1),
            revoke_sessions: true,
            sender: None,
        }
    }
}

// -------------------- EmailChangeConfig --------------------

#[derive(Debug, Clone)]
pub struct EmailChangeConfig {
    /// Whether users can change their email address.
    pub enabled: bool,

    /// Whether users can update their email without verification.
    /// This should generally remain disabled.
    pub update_without_verification: bool,

    /// Integration for sending email-change confirmation emails.
    pub sender: Option<Arc<dyn ChangeEmailSender>>,
}

impl Default for EmailChangeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            update_without_verification: false,
            sender: None,
        }
    }
}
