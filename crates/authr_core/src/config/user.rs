use std::sync::Arc;

use chrono::Duration;

use crate::config::DeleteAccountVerificationSender;

#[derive(Debug, Clone)]
pub struct UserConfig {
    // TODO: Uncomment email change
    // /// Whether users can change their email address.
    // pub change_email_enabled: bool,
    // /// Whether users can update their email without verification.
    // /// This should generally remain disabled.
    // pub update_email_without_verification: bool,
    // /// Integration for sending email-change confirmation emails.
    // pub change_email_sender: Option<Arc<dyn ChangeEmailSender>>,
    //
    /// Whether users can delete their accounts.
    pub delete_user_enabled: bool,
    /// Integration for sending account deletion verification emails.
    pub delete_user_sender: Option<Arc<dyn DeleteAccountVerificationSender>>,
    /// Lifetime of account deletion verification tokens.
    pub delete_token_expires_in: Duration,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            // TODO: Uncomment after implementing email change
            // change_email_enabled: false,
            // update_email_without_verification: false,
            // change_email_sender: None,
            //
            delete_user_enabled: false,
            delete_user_sender: None,
            delete_token_expires_in: Duration::days(1),
        }
    }
}
