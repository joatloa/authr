use std::{error::Error, fmt::Debug};

use async_trait::async_trait;
use authr_common::types::User;

// -------------------- Email Delivery --------------------

#[async_trait]
pub trait PasswordResetSender: Send + Sync + Debug {
    async fn send_reset_password(
        &self,
        user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}

#[async_trait]
pub trait EmailVerificationSender: Send + Sync + Debug {
    async fn send_verification(
        &self,
        user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}

#[async_trait]
pub trait ChangeEmailSender: Send + Sync + Debug {
    async fn send_change_email_confirmation(
        &self,
        user: User,
        new_email: String,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}

#[async_trait]
pub trait DeleteAccountVerificationSender: Send + Sync + Debug {
    async fn send_delete_account_verification(
        &self,
        user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}
