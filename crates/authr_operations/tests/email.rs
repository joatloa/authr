use std::{
    error::Error,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use authr_common::types::{User, Verification};
use authr_core::{
    config::{AuthrConfig, EmailVerificationSender},
    error::AuthrCoreError,
};
use authr_operations::email::{
    SendVerificationEmailInput, VERIFICATION_PREFIX_EMAIL, VerifyEmailInput,
    send_verification_email, verify_email,
};
use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

mod common;
use common::{create_context, create_context_with, create_database};

// -------------------- Constants --------------------

const REQUEST_ORIGIN: &str = "https://app.example.com";

// -------------------- Helpers --------------------

#[derive(Debug, Clone)]
struct SentEmail {
    email: String,
    url: String,
    token: String,
}

#[derive(Debug, Default)]
struct TestEmailSender {
    sent: Mutex<Option<SentEmail>>,
    should_fail: bool,
}

impl TestEmailSender {
    fn new() -> Self {
        Self::default()
    }

    fn failing() -> Self {
        Self {
            sent: Mutex::new(None),
            should_fail: true,
        }
    }

    fn sent(&self) -> Option<SentEmail> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl EmailVerificationSender for TestEmailSender {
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

async fn create_context_with_verification(
    sender: Option<Arc<dyn EmailVerificationSender>>,
) -> authr_core::context::AuthrContext<authr_database::redb::RedbDatabase> {
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );

    config.email_verification.enabled = true;
    config.email_verification.send_on_sign_up = false;
    config.email_verification.send_on_sign_in = false;
    config.email_verification.sender = sender;

    create_context_with(create_database().await, config).await
}

async fn user_id(
    ctx: &authr_core::context::AuthrContext<authr_database::redb::RedbDatabase>,
    email: &str,
) -> String {
    ctx.store()
        .find_user_by_email(email)
        .await
        .unwrap()
        .unwrap()
        .id
        .to_string()
}

async fn create_user(
    ctx: &authr_core::context::AuthrContext<authr_database::redb::RedbDatabase>,
    email: &str,
    email_verified: bool,
) -> User {
    let user = User::new(
        "Test User".to_string(),
        email.to_string(),
        email_verified,
        None,
    );

    ctx.store().create_user(user.clone()).await.unwrap();

    user
}

async fn create_verification(
    ctx: &authr_core::context::AuthrContext<authr_database::redb::RedbDatabase>,
    user_id: &str,
    token: &str,
    expires_at: chrono::DateTime<Utc>,
) {
    ctx.store()
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_EMAIL}{token}"),
            user_id.to_string(),
            expires_at,
        ))
        .await
        .unwrap();
}

// -------------------- Send Verification --------------------

#[tokio::test]
async fn send_verification_email_requires_sender() {
    // ----- Setup
    let ctx = create_context_with_verification(None).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "user@example.com".to_string(),
            callback_url: None,
        },
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::EmailVerificationSenderMissing)
    ));
}

#[tokio::test]
async fn send_verification_email_ignores_unknown_email() {
    // ----- Setup
    let sender = Arc::new(TestEmailSender::new());
    let ctx = create_context_with_verification(Some(sender.clone())).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "unknown@example.com".to_string(),
            callback_url: None,
        },
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_ignores_already_verified_user() {
    // ----- Setup
    let sender = Arc::new(TestEmailSender::new());
    let ctx = create_context_with_verification(Some(sender.clone())).await;
    create_user(&ctx, "user@example.com", true).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "user@example.com".to_string(),
            callback_url: None,
        },
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_sends_normalized_address_and_callback_url() {
    // ----- Setup
    let sender = Arc::new(TestEmailSender::new());
    let ctx = create_context_with_verification(Some(sender.clone())).await;
    create_user(&ctx, "user@example.com", false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "  USER@EXAMPLE.COM  ".to_string(),
            callback_url: Some("https://app.example.com/dashboard".to_string()),
        },
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());

    let sent = sender.sent().expect("verification email should be sent");

    assert_eq!(sent.email, "user@example.com");

    let url = Url::parse(&sent.url).unwrap();

    assert_eq!(url.origin().ascii_serialization(), REQUEST_ORIGIN);
    assert_eq!(url.path(), "/verify-email");

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(query.get("token"), Some(&sent.token));
    assert_eq!(
        query.get("callbackURL"),
        Some(&"https://app.example.com/dashboard".to_string())
    );

    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await
        .unwrap()
        .expect("verification should be stored");

    assert_eq!(verification.value, user_id(&ctx, "user@example.com").await);
}

#[tokio::test]
async fn send_verification_email_uses_default_callback_url() {
    // ----- Setup
    let sender = Arc::new(TestEmailSender::new());
    let ctx = create_context_with_verification(Some(sender.clone())).await;
    create_user(&ctx, "user@example.com", false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "user@example.com".to_string(),
            callback_url: None,
        },
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());

    let sent = sender.sent().expect("verification email should be sent");
    let url = Url::parse(&sent.url).unwrap();

    let callback_url = url
        .query_pairs()
        .find(|(key, _)| key == "callbackURL")
        .map(|(_, value)| value.into_owned());

    assert_eq!(callback_url.as_deref(), Some("/"));
}

#[tokio::test]
async fn send_verification_email_returns_delivery_error() {
    // ----- Setup
    let sender = Arc::new(TestEmailSender::failing());
    let ctx = create_context_with_verification(Some(sender.clone())).await;
    create_user(&ctx, "user@example.com", false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "user@example.com".to_string(),
            callback_url: None,
        },
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::VerificationEmailDeliveryFailed)
    ));
    assert!(sender.sent().is_some());
}

// -------------------- Verify Email --------------------

#[tokio::test]
async fn verify_email_requires_enabled_verification() {
    // ----- Setup
    let ctx = create_context().await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: Uuid::new_v4().to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::EmailVerificationDisabled)
    ));
}

#[tokio::test]
async fn verify_email_rejects_unknown_token() {
    // ----- Setup
    let ctx = create_context_with_verification(None).await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: Uuid::new_v4().to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn verify_email_rejects_expired_token() {
    // ----- Setup
    let ctx = create_context_with_verification(None).await;
    let user = create_user(&ctx, "user@example.com", false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        &user.id.to_string(),
        &token,
        Utc::now() - Duration::minutes(1),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::VerificationExpired)));

    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{token}"))
        .await
        .unwrap();

    assert!(verification.is_none());
}

#[tokio::test]
async fn verify_email_rejects_missing_user() {
    // ----- Setup
    let ctx = create_context_with_verification(None).await;
    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        &Uuid::new_v4().to_string(),
        &token,
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::UserNotFound)));
}

#[tokio::test]
async fn verify_email_marks_user_as_verified() {
    // ----- Setup
    let ctx = create_context_with_verification(None).await;
    let user = create_user(&ctx, "user@example.com", false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        &user.id.to_string(),
        &token,
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.user.email_verified);
    assert!(!result.already_verified);
    assert_eq!(result.user.id, user.id);

    // ----- Verify token consumption
    let second_attempt = verify_email(&ctx, VerifyEmailInput { token }).await;

    assert!(matches!(
        second_attempt,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn verify_email_reports_already_verified_user() {
    // ----- Setup
    let ctx = create_context_with_verification(None).await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        &user.id.to_string(),
        &token,
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(&ctx, VerifyEmailInput { token })
        .await
        .unwrap();

    // ----- Verify response
    assert!(result.user.email_verified);
    assert!(result.already_verified);
    assert_eq!(result.user.id, user.id);
}
