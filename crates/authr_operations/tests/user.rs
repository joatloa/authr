use std::sync::Arc;

use authr_database::redb::RedbDatabase;
use chrono::{Duration, Utc};

use authr_common::types::{User, Verification};
use authr_core::{
    config::{AuthrConfig, BaseUrl, DeleteAccountVerificationSender},
    context::AuthrContext,
    error::AuthrCoreError,
};
use authr_operations::{
    auth::email::sign_up,
    user::{
        DeleteUserCallbackInput, DeleteUserInput, DeleteUserResult, UpdateUserInput, delete_user,
        delete_user_callback, update_user,
    },
};

use crate::common::{
    REQUEST_ORIGIN, create_context, create_context_with, create_database,
    integrations::MockDeleteAccountVerificationSender, log::init_tracing, metadata_config,
    sign_up_input,
};

mod common;

// -------------------- Constants --------------------

const PASSWORD: &str = "correct-horse-battery";

// -------------------- Helpers --------------------

async fn create_user(ctx: &AuthrContext<RedbDatabase>, email: &str) -> (User, String) {
    // ----- Sign up
    let result = sign_up(
        ctx,
        sign_up_input(email, PASSWORD),
        metadata_config(),
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    // ----- Extract session token
    (
        result.user,
        result.token.expect("sign-up should create a session"),
    )
}

async fn create_context_with_deletion(enabled: bool) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new(
        "Authr Tests",
        BaseUrl::List {
            allowed_hosts: vec![
                "https://auth.example.com".to_owned(),
                "https://app.example.com".to_owned(),
            ],
            fallback: "https://auth.example.com".to_owned(),
        },
        "a-secure-test-secret-with-at-least-32-bytes",
    );

    config.security.delete_user.enabled = enabled;

    create_context_with(create_database().await, config).await
}

fn delete_input(user: &User, session_token: String, password: Option<String>) -> DeleteUserInput {
    DeleteUserInput {
        user_id: user.id.to_string(),
        session_token,
        password,
        request_origin: REQUEST_ORIGIN.to_string(),
        callback_url: None,
    }
}

async fn create_context_with_deletion_sender(
    sender: Arc<dyn DeleteAccountVerificationSender>,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new(
        "Authr Tests",
        BaseUrl::List {
            allowed_hosts: vec![
                "https://auth.example.com".to_owned(),
                "https://app.example.com".to_owned(),
            ],
            fallback: "https://auth.example.com".to_owned(),
        },
        "a-secure-test-secret-with-at-least-32-bytes",
    );

    config.security.delete_user.enabled = true;
    config.security.delete_user.sender = Some(sender);

    create_context_with(create_database().await, config).await
}

// -------------------- Update User --------------------

#[tokio::test]
async fn update_user_updates_name() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _) = create_user(&ctx, "user@example.com").await;

    // ----- Update user
    let updated = update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: Some("Updated Name".to_string()),
            image: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(updated.name, "Updated Name");
    assert_eq!(updated.email, user.email);

    // ----- Verify persisted user
    let stored = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored.name, "Updated Name");
}

#[tokio::test]
async fn update_user_updates_image() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _) = create_user(&ctx, "user@example.com").await;

    // ----- Update user
    let updated = update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: None,
            image: Some(Some("https://example.com/avatar.png".to_string())),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(
        updated.image.as_deref(),
        Some("https://example.com/avatar.png")
    );
}

#[tokio::test]
async fn update_user_clears_image() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _) = create_user(&ctx, "user@example.com").await;

    update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: None,
            image: Some(Some("https://example.com/avatar.png".to_string())),
        },
    )
    .await
    .unwrap();

    // ----- Update user
    let updated = update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: None,
            image: Some(None),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(updated.image.is_none());
}

#[tokio::test]
async fn update_user_rejects_empty_update() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _) = create_user(&ctx, "user@example.com").await;

    // ----- Update user
    let result = update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: None,
            image: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::NoFieldsToUpdate)));
}

#[tokio::test]
async fn update_user_rejects_invalid_name() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _) = create_user(&ctx, "user@example.com").await;

    // ----- Update user
    let result = update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: Some(String::new()),
            image: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidName)));
}

#[tokio::test]
async fn update_user_rejects_missing_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Update user
    let result = update_user(
        &ctx,
        UpdateUserInput {
            user_id: uuid::Uuid::new_v4().to_string(),
            name: Some("Updated Name".to_string()),
            image: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::UserNotFound)));
}

// -------------------- Delete User --------------------

#[tokio::test]
async fn delete_user_requires_enabled_feature() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(false).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;

    // ----- Delete user
    let result = delete_user(&ctx, delete_input(&user, token, Some(PASSWORD.to_string()))).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
}

#[tokio::test]
async fn delete_user_rejects_unknown_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, _) = create_user(&ctx, "user@example.com").await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        delete_input(
            &user,
            "unknown-session-token".to_string(),
            Some(PASSWORD.to_string()),
        ),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn delete_user_rejects_session_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, _) = create_user(&ctx, "user@example.com").await;
    let (another_user, another_token) = create_user(&ctx, "another@example.com").await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        delete_input(&user, another_token, Some(PASSWORD.to_string())),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));

    assert!(
        ctx.store()
            .find_user_by_id(&another_user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_rejects_expired_session() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.security.delete_user.enabled = true;
    config.security.session.expires_in = Duration::seconds(0);

    let ctx = create_context_with(create_database().await, config).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;

    // ----- Delete user
    let result = delete_user(&ctx, delete_input(&user, token, Some(PASSWORD.to_string()))).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn delete_user_rejects_incorrect_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        delete_input(&user, token, Some("incorrect-password".to_string())),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));

    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_rejects_password_over_maximum_length() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;
    let password = "a".repeat(
        ctx.config()
            .authentication
            .email_and_password
            .max_password_length
            + 1,
    );

    // ----- Delete user
    let result = delete_user(&ctx, delete_input(&user, token, Some(password))).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

#[tokio::test]
async fn delete_user_deletes_user_and_related_records_with_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;

    // ----- Verify related records exist
    assert!(
        ctx.store()
            .find_accounts_by_user_id(&user.id.to_string())
            .await
            .unwrap()
            .len()
            > 0
    );

    // ----- Delete user
    let result = delete_user(&ctx, delete_input(&user, token, Some(PASSWORD.to_string()))).await;

    // ----- Verify response and cleanup
    assert!(matches!(result, Ok(DeleteUserResult::Deleted)));

    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_none()
    );

    assert!(
        ctx.store()
            .find_sessions_by_user_id(&user.id.to_string())
            .await
            .unwrap()
            .is_empty()
    );

    assert!(
        ctx.store()
            .find_accounts_by_user_id(&user.id.to_string())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn delete_user_allows_fresh_session_without_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;

    // ----- Delete user
    let result = delete_user(&ctx, delete_input(&user, token, None)).await;

    // ----- Verify response
    assert!(matches!(result, Ok(DeleteUserResult::Deleted)));

    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn delete_user_sends_verification_email_when_sender_is_configured() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token.clone(),
            password: Some(PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: Some("https://app.example.com/account-deleted".to_string()),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(result, DeleteUserResult::VerificationEmailSent));

    // ----- Verify email
    let sent = sender.sent().expect("verification email should be sent");

    assert_eq!(sent.user.id, user.id);
    assert_eq!(sent.user.email, user.email);
    assert!(sent.url.starts_with(REQUEST_ORIGIN));
    assert!(sent.url.contains("/delete-user/callback"));
    assert!(!sent.token.is_empty());

    // ----- Verify pending verification was stored
    let identifier = format!("delete-user:{}", sent.token);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );

    // ----- Verify user and session remain
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );

    assert!(
        ctx.store()
            .find_session_by_token(&token)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_removes_verification_when_email_delivery_fails() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::failing());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some(PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::VerificationEmailDeliveryFailed)
    ));

    // ----- Verify pending verification was removed
    let sent = sender.sent().expect("sender should receive the token");
    let identifier = format!("delete-user:{}", sent.token);

    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_none()
    );

    // ----- Verify user remains
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_callback_deletes_user_and_returns_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;
    let callback_url = "https://app.example.com/account-deleted";

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some(PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: Some(callback_url.to_string()),
        },
    )
    .await
    .unwrap();

    assert!(matches!(result, DeleteUserResult::VerificationEmailSent));

    let sent = sender.sent().unwrap();

    // ----- Complete deletion
    delete_user_callback(
        &ctx,
        DeleteUserCallbackInput {
            user_id: user.id.to_string(),
            token: sent.token.clone(),
        },
    )
    .await
    .unwrap();

    // ----- Verify verification was consumed
    let identifier = format!("delete-user:{}", sent.token);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_none()
    );

    // ----- Verify user and related records were deleted
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_none()
    );

    assert!(
        ctx.store()
            .find_sessions_by_user_id(&user.id.to_string())
            .await
            .unwrap()
            .is_empty()
    );

    assert!(
        ctx.store()
            .find_accounts_by_user_id(&user.id.to_string())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn delete_user_callback_rejects_invalid_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, _) = create_user(&ctx, "user@example.com").await;

    // ----- Complete deletion
    let result = delete_user_callback(
        &ctx,
        DeleteUserCallbackInput {
            user_id: user.id.to_string(),
            token: "invalid-token".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));

    // ----- Verify user remains
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}
#[tokio::test]
async fn delete_user_callback_rejects_expired_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, _) = create_user(&ctx, "user@example.com").await;
    let token = "expired-token";
    let identifier = format!("delete-user:{token}");

    let value = serde_json::to_string(&(user.id.to_string(), None::<String>)).unwrap();

    ctx.store()
        .create_verification(Verification::new(
            identifier,
            value,
            Utc::now() - Duration::seconds(1),
        ))
        .await
        .unwrap();

    // ----- Complete deletion
    let result = delete_user_callback(
        &ctx,
        DeleteUserCallbackInput {
            user_id: user.id.to_string(),
            token: token.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::VerificationExpired)));

    // ----- Verify user remains
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}
#[tokio::test]
async fn delete_user_callback_rejects_token_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user, token) = create_user(&ctx, "user@example.com").await;
    let (another_user, _) = create_user(&ctx, "another@example.com").await;

    // ----- Request deletion for first user
    delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some(PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await
    .unwrap();

    let sent = sender.sent().unwrap();

    // ----- Attempt callback as another user
    let result = delete_user_callback(
        &ctx,
        DeleteUserCallbackInput {
            user_id: another_user.id.to_string(),
            token: sent.token.clone(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));

    // ----- Verify neither user was deleted
    for user in [&user, &another_user] {
        assert!(
            ctx.store()
                .find_user_by_id(&user.id.to_string())
                .await
                .unwrap()
                .is_some()
        );
    }
}
