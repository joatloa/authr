use std::{
    error::Error,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use authr_common::types::{User, Verification};
use authr_core::{
    config::{
        AuthrConfig, ChangeEmailSender, DeleteAccountVerificationSender, EmailVerificationSender,
        PasswordResetSender,
    },
    error::AuthrCoreError,
};
use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

// -------------------- Password Reset Sender --------------------

#[derive(Debug, Clone)]
pub struct SentPasswordReset {
    pub user: User,
    pub url: String,
    pub token: String,
}

#[derive(Debug, Default)]
pub struct MockPasswordResetSender {
    pub sent: Mutex<Option<SentPasswordReset>>,
    pub should_fail: bool,
}

impl MockPasswordResetSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failing() -> Self {
        Self {
            sent: Mutex::new(None),
            should_fail: true,
        }
    }

    pub fn sent(&self) -> Option<SentPasswordReset> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl PasswordResetSender for MockPasswordResetSender {
    async fn send_reset_password(
        &self,
        user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        *self.sent.lock().unwrap() = Some(SentPasswordReset { user, url, token });

        if self.should_fail {
            return Err(Box::new(std::io::Error::other("delivery failed")));
        }

        Ok(())
    }
}

// -------------------- Email Verification Sender --------------------

#[derive(Debug, Clone)]
pub struct SentEmail {
    pub email: String,
    pub url: String,
    pub token: String,
}

#[derive(Debug, Default)]
pub struct MockEmailVerificationSender {
    pub sent: Mutex<Option<SentEmail>>,
    pub should_fail: bool,
}

impl MockEmailVerificationSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failing() -> Self {
        Self {
            sent: Mutex::new(None),
            should_fail: true,
        }
    }

    pub fn sent(&self) -> Option<SentEmail> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl EmailVerificationSender for MockEmailVerificationSender {
    async fn send_verification(
        &self,
        user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        *self.sent.lock().unwrap() = Some(SentEmail {
            email: user.email,
            url,
            token,
        });

        if self.should_fail {
            return Err(Box::new(std::io::Error::other("delivery failed")));
        }

        Ok(())
    }
}

// -------------------- Delete User Sender --------------------

#[derive(Debug, Clone)]
pub struct SentDeleteEmail {
    pub user: User,
    pub url: String,
    pub token: String,
}

#[derive(Debug, Default)]
pub struct MockDeleteAccountVerificationSender {
    pub sent: Mutex<Option<SentDeleteEmail>>,
    pub should_fail: bool,
}

impl MockDeleteAccountVerificationSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failing() -> Self {
        Self {
            sent: Mutex::new(None),
            should_fail: true,
        }
    }

    pub fn sent(&self) -> Option<SentDeleteEmail> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl DeleteAccountVerificationSender for MockDeleteAccountVerificationSender {
    async fn send_delete_account_verification(
        &self,
        user: User,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        *self.sent.lock().unwrap() = Some(SentDeleteEmail { user, url, token });

        if self.should_fail {
            return Err(Box::new(std::io::Error::other("delivery failed")));
        }

        Ok(())
    }
}

// -------------------- Change Email Sender --------------------

#[derive(Debug, Clone)]
pub struct SentChangeEmail {
    pub user: User,
    pub new_email: String,
    pub url: String,
    pub token: String,
}

#[derive(Debug, Default)]
pub struct MockChangeEmailSender {
    pub sent: Mutex<Option<SentChangeEmail>>,
    pub should_fail: bool,
}

impl MockChangeEmailSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failing() -> Self {
        Self {
            sent: Mutex::new(None),
            should_fail: true,
        }
    }

    pub fn sent(&self) -> Option<SentChangeEmail> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl ChangeEmailSender for MockChangeEmailSender {
    async fn send_change_email_confirmation(
        &self,
        user: User,
        new_email: String,
        url: String,
        token: String,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        *self.sent.lock().unwrap() = Some(SentChangeEmail {
            user,
            new_email,
            url,
            token,
        });

        if self.should_fail {
            return Err(Box::new(std::io::Error::other("delivery failed")));
        }

        Ok(())
    }
}
