use std::sync::Arc;

use authr_common::types::{Session, User, Verification};
use authr_core::{
    config::{AuthrConfig, ChangeEmailSender, EmailVerificationSender},
    context::AuthrContext,
    error::AuthrCoreError,
};
use authr_database::redb::RedbDatabase;
use authr_operations::email::{
    ChangeEmailInput, ChangeEmailResult, SendVerificationEmailInput, VERIFICATION_PREFIX_EMAIL,
    VerifyEmailInput, change_email, send_verification_email, verify_email,
};
use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

mod common;
use crate::common::{
    REQUEST_ORIGIN, create_context, create_context_with, create_database,
    integrations::{MockChangeEmailSender, MockEmailVerificationSender},
    log::init_tracing,
};

// -------------------- Helpers --------------------

async fn create_context_with_verification(
    sender: Option<Arc<dyn EmailVerificationSender>>,
) -> AuthrContext<RedbDatabase> {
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

async fn create_context_with_email_change(
    email_sender: Option<Arc<dyn EmailVerificationSender>>,
    change_sender: Option<Arc<dyn ChangeEmailSender>>,
    update_without_verification: bool,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );

    config.email_verification.enabled = true;
    config.email_verification.send_on_sign_up = false;
    config.email_verification.send_on_sign_in = false;
    config.email_verification.sender = email_sender;

    config.user.change_email_enabled = true;
    config.user.update_email_without_verification = update_without_verification;
    config.user.change_email_sender = change_sender;

    create_context_with(create_database().await, config).await
}

async fn create_user(ctx: &AuthrContext<RedbDatabase>, email: &str, email_verified: bool) -> User {
    let user = User::new(
        "Test User".to_string(),
        email.to_string(),
        email_verified,
        None,
    );

    ctx.store().create_user(user.clone()).await.unwrap();

    user
}

async fn create_session(ctx: &AuthrContext<RedbDatabase>, user_id: Uuid) -> String {
    let session = Session::new(user_id, None, None);
    let token = session.token.clone();

    ctx.store()
        .create_session(session, ctx.session_lifetime(true))
        .await
        .unwrap();

    token
}

async fn create_verification(
    ctx: &AuthrContext<RedbDatabase>,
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

fn verify_input(token: impl Into<String>) -> VerifyEmailInput {
    VerifyEmailInput {
        token: token.into(),
        request_origin: REQUEST_ORIGIN.to_string(),
        callback_url: None,
    }
}

fn change_email_input(user: &User, session_token: String, new_email: &str) -> ChangeEmailInput {
    ChangeEmailInput {
        user_id: user.id.to_string(),
        session_token,
        new_email: new_email.to_string(),
        request_origin: REQUEST_ORIGIN.to_string(),
        callback_url: None,
    }
}

// -------------------- Send Verification --------------------

#[tokio::test]
async fn send_verification_email_requires_sender() {
    init_tracing();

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
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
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
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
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
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone())).await;
    let user = create_user(&ctx, "user@example.com", false).await;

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

    assert_eq!(verification.value, user.id.to_string());
}

#[tokio::test]
async fn send_verification_email_uses_default_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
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
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());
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
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Verify email
    let result = verify_email(&ctx, verify_input(Uuid::new_v4().to_string())).await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::EmailVerificationDisabled)
    ));
}

#[tokio::test]
async fn verify_email_rejects_unknown_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None).await;

    // ----- Verify email
    let result = verify_email(&ctx, verify_input(Uuid::new_v4().to_string())).await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn verify_email_rejects_expired_token() {
    init_tracing();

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
    let result = verify_email(&ctx, verify_input(token.clone())).await;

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
    init_tracing();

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
    let result = verify_email(&ctx, verify_input(token)).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::UserNotFound)));
}

#[tokio::test]
async fn verify_email_marks_user_as_verified() {
    init_tracing();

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
    let result = verify_email(&ctx, verify_input(token.clone()))
        .await
        .unwrap();

    // ----- Verify response
    assert!(result.user.email_verified);
    assert!(!result.already_verified);
    assert!(!result.is_email_change);
    assert_eq!(result.user.id, user.id);

    // ----- Verify token consumption
    let second_attempt = verify_email(&ctx, verify_input(token)).await;

    assert!(matches!(
        second_attempt,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn verify_email_reports_already_verified_user() {
    init_tracing();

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
    let result = verify_email(&ctx, verify_input(token)).await.unwrap();

    // ----- Verify response
    assert!(result.user.email_verified);
    assert!(result.already_verified);
    assert!(!result.is_email_change);
    assert_eq!(result.user.id, user.id);
}

// -------------------- Change Email --------------------

#[tokio::test]
async fn change_email_requires_enabled_feature() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", false).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, "new@example.com"),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::FeatureDisabled("Changing email"))
    ));
}

#[tokio::test]
async fn change_email_rejects_unchanged_email() {
    init_tracing();

    // ----- Setup
    let change_sender = Arc::new(MockChangeEmailSender::new());
    let ctx = create_context_with_email_change(None, Some(change_sender.clone()), false).await;

    let user = create_user(&ctx, "user@example.com", true).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, " USER@example.com "),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::EmailUnchanged)));
    assert!(change_sender.sent().is_none());
}

#[tokio::test]
async fn change_email_ignores_existing_email() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx = create_context_with_email_change(
        Some(email_sender.clone()),
        Some(change_sender.clone()),
        false,
    )
    .await;

    let user = create_user(&ctx, "user@example.com", true).await;
    create_user(&ctx, "existing@example.com", false).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, "existing@example.com"),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(result, ChangeEmailResult::RequestIgnored));
    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "user@example.com");
}

#[tokio::test]
async fn change_email_updates_unverified_user_immediately_when_configured() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_email_change(None, None, true).await;
    let user = create_user(&ctx, "user@example.com", false).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, " NEW@example.com "),
    )
    .await
    .unwrap();

    // ----- Verify response
    let ChangeEmailResult::EmailUpdated(updated_user) = result else {
        panic!("email should be updated immediately");
    };

    assert_eq!(updated_user.email, "new@example.com");
    assert!(!updated_user.email_verified);

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "new@example.com");
    assert!(!stored_user.email_verified);
}

#[tokio::test]
async fn change_email_sends_verification_to_new_address_for_unverified_user() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(Some(email_sender.clone()), Some(change_sender), false)
            .await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Request email change
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, "new@example.com"),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(result, ChangeEmailResult::VerificationEmailSent));

    let sent = email_sender
        .sent()
        .expect("verification email should be sent to the new address");

    assert_eq!(sent.email, "new@example.com");

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "user@example.com");
    assert!(!stored_user.email_verified);

    // ----- Verify new email
    let result = verify_email(&ctx, verify_input(sent.token)).await.unwrap();

    assert_eq!(result.user.email, "new@example.com");
    assert!(!result.user.email_verified);
    assert!(!result.already_verified);
    assert!(result.is_email_change);
}

#[tokio::test]
async fn change_email_confirms_current_address_then_verifies_new_address() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx = create_context_with_email_change(
        Some(email_sender.clone()),
        Some(change_sender.clone()),
        false,
    )
    .await;

    let user = create_user(&ctx, "user@example.com", true).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Request email change
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, "new@example.com"),
    )
    .await
    .unwrap();

    // ----- Verify confirmation email
    assert!(matches!(result, ChangeEmailResult::VerificationEmailSent));

    let confirmation = change_sender
        .sent()
        .expect("confirmation email should be sent to the current address");

    assert_eq!(confirmation.user.email, "user@example.com");
    assert_eq!(confirmation.new_email, "new@example.com");

    // ----- Confirm current email
    let result = verify_email(&ctx, verify_input(confirmation.token))
        .await
        .unwrap();

    assert!(result.is_email_change);
    assert_eq!(result.user.email, "user@example.com");

    let new_email_verification = email_sender
        .sent()
        .expect("verification email should be sent to the new address");

    assert_eq!(new_email_verification.email, "new@example.com");

    // ----- Verify new email
    let result = verify_email(&ctx, verify_input(new_email_verification.token))
        .await
        .unwrap();

    assert!(result.is_email_change);
    assert_eq!(result.user.email, "new@example.com");
    assert!(result.user.email_verified);

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "new@example.com");
    assert!(stored_user.email_verified);
}

#[tokio::test]
async fn change_email_returns_delivery_error_and_removes_verification() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::failing());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(Some(email_sender.clone()), Some(change_sender), false)
            .await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Request email change
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, "new@example.com"),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::VerificationEmailDeliveryFailed)
    ));

    let sent = email_sender
        .sent()
        .expect("sender should have received the attempted email");

    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await
        .unwrap();

    assert!(verification.is_none());

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "user@example.com");
}

#[tokio::test]
async fn change_email_requires_verification_sender_when_immediate_update_is_disabled() {
    init_tracing();

    // ----- Setup
    let change_sender = Arc::new(MockChangeEmailSender::new());
    let ctx = create_context_with_email_change(None, Some(change_sender), false).await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let session_token = create_session(&ctx, user.id).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        change_email_input(&user, session_token, "new@example.com"),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::EmailVerificationSenderMissing)
    ));

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "user@example.com");
}
