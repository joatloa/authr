use std::error::Error;

use async_trait::async_trait;
use authr::plugins::auth::{
    config::{
        ChangeEmailSender, DeleteAccountVerificationSender, EmailVerificationSender,
        PasswordResetSender,
    },
    types::User,
};

#[derive(Debug)]
pub struct ConsoleEmailSender;

impl ConsoleEmailSender {
    fn print_link(kind: &str, url: &str, token: &str) {
        println!();
        println!("========== {kind} ==========");
        println!("URL:   {url}");
        println!("Token: {token}");
        println!("================================");
        println!();
    }
}

#[async_trait]
impl PasswordResetSender for ConsoleEmailSender {
    async fn send_reset_password(
        &self,
        _user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        Self::print_link("Password Reset", &url, &token);
        Ok(())
    }
}

#[async_trait]
impl EmailVerificationSender for ConsoleEmailSender {
    async fn send_verification(
        &self,
        _user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        Self::print_link("Email Verification", &url, &token);
        Ok(())
    }
}

#[async_trait]
impl ChangeEmailSender for ConsoleEmailSender {
    async fn send_change_email_confirmation(
        &self,
        _user: User,
        new_email: String,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        println!("Changing email to: {new_email}");
        Self::print_link("Email Change Confirmation", &url, &token);
        Ok(())
    }
}

#[async_trait]
impl DeleteAccountVerificationSender for ConsoleEmailSender {
    async fn send_delete_account_verification(
        &self,
        _user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        Self::print_link("Account Deletion Confirmation", &url, &token);
        Ok(())
    }
}
