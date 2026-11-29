use authr_common::types::User;
use authr_core::{config::AuthrConfig, context::AuthrContext, error::AuthrCoreError};
use authr_database::redb::RedbDatabase;
use authr_operations::{
    auth::{
        MetadataConfig,
        email::{SignUpInput, sign_up},
    },
    user::{DeleteUserInput, UpdateUserInput, delete_user, update_user},
};
use chrono::Duration;

mod common;

// -------------------- Constants --------------------

const REQUEST_ORIGIN: &str = "https://app.example.com";
const PASSWORD: &str = "correct-horse-battery";

// -------------------- Helpers --------------------

async fn create_user(ctx: &AuthrContext<RedbDatabase>) -> (User, String) {
    // ----- Sign up
    let result = sign_up(
        ctx,
        SignUpInput {
            email: "user@example.com".to_string(),
            password: PASSWORD.to_string(),
            name: "Test User".to_string(),
            image: None,
            remember_me: false,
            callback_url: None,
        },
        MetadataConfig {
            ip_address: None,
            user_agent: None,
        },
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    // ----- Extract session token
    let token = result.token.expect("sign-up should create a session");

    (result.user, token)
}

async fn create_user_with_email(ctx: &AuthrContext<RedbDatabase>, email: &str) -> (User, String) {
    // ----- Sign up
    let result = sign_up(
        ctx,
        SignUpInput {
            email: email.to_string(),
            password: PASSWORD.to_string(),
            name: "Another User".to_string(),
            image: None,
            remember_me: false,
            callback_url: None,
        },
        MetadataConfig {
            ip_address: None,
            user_agent: None,
        },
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
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );

    config.user.delete_user_enabled = enabled;

    common::create_context_with(common::create_database().await, config).await
}

// -------------------- Update User --------------------

#[tokio::test]
async fn update_user_updates_name() {
    // ----- Setup
    let ctx = common::create_context().await;
    let (user, _) = create_user(&ctx).await;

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
}

#[tokio::test]
async fn update_user_updates_image() {
    // ----- Setup
    let ctx = common::create_context().await;
    let (user, _) = create_user(&ctx).await;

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
    // ----- Setup
    let ctx = common::create_context().await;
    let (user, _) = create_user(&ctx).await;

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
    // ----- Setup
    let ctx = common::create_context().await;
    let (user, _) = create_user(&ctx).await;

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
    // ----- Setup
    let ctx = common::create_context().await;
    let (user, _) = create_user(&ctx).await;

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
    // ----- Setup
    let ctx = common::create_context().await;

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
    // ----- Setup
    let ctx = create_context_with_deletion(false).await;
    let (user, token) = create_user(&ctx).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some(PASSWORD.to_string()),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::AuthenticationDisabled("User deletion"))
    ));
}

#[tokio::test]
async fn delete_user_rejects_unknown_session() {
    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, _) = create_user(&ctx).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: "unknown-session-token".to_string(),
            password: Some(PASSWORD.to_string()),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn delete_user_rejects_session_owned_by_another_user() {
    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, _) = create_user(&ctx).await;
    let (another_user, another_token) = create_user_with_email(&ctx, "another@example.com").await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: another_token,
            password: Some(PASSWORD.to_string()),
        },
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
    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.user.delete_user_enabled = true;
    config.session.expires_in = Duration::seconds(0);

    let ctx = common::create_context_with(common::create_database().await, config).await;
    let (user, token) = create_user(&ctx).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some(PASSWORD.to_string()),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn delete_user_rejects_incorrect_password() {
    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some("incorrect-password".to_string()),
        },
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
    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx).await;
    let password = "a".repeat(ctx.config().email_and_password.max_password_length + 1);

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some(password),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

#[tokio::test]
async fn delete_user_deletes_user_and_related_records_with_password() {
    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx).await;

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
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: Some(PASSWORD.to_string()),
        },
    )
    .await;

    // ----- Verify response and cleanup
    assert!(result.is_ok());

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
    // ----- Setup
    let ctx = create_context_with_deletion(true).await;
    let (user, token) = create_user(&ctx).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: token,
            password: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());

    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_none()
    );
}
