use authr_core::error::AuthrCoreError;
use authr_operations::{
    auth::{
        MetadataConfig,
        email::{SignInEmailInput, SignUpInput, sign_in_email, sign_up},
    },
    session::{get_session, list_sessions, revoke_other_sessions, revoke_session, revoke_sessions},
};

mod common;
use common::create_context;

// -------------------- Constants --------------------

const REQUEST_ORIGIN: &str = "https://app.example.com";

// -------------------- Helpers --------------------

fn sign_up_input(email: &str) -> SignUpInput {
    SignUpInput {
        email: email.to_string(),
        password: "password123".to_string(),
        name: "Test User".to_string(),
        image: None,
        remember_me: false,
        callback_url: None,
    }
}

fn sign_in_input(email: &str) -> SignInEmailInput {
    SignInEmailInput {
        email: email.to_string(),
        password: "password123".to_string(),
        remember_me: false,
        callback_url: None,
    }
}

fn metadata_config() -> MetadataConfig {
    MetadataConfig {
        ip_address: None,
        user_agent: None,
    }
}

async fn create_user_with_session(
    ctx: &authr_core::context::AuthrContext<authr_database::redb::RedbDatabase>,
    email: &str,
) -> (String, String) {
    let result = sign_up(ctx, sign_up_input(email), metadata_config(), REQUEST_ORIGIN)
        .await
        .unwrap();

    (result.user.id.to_string(), result.token.unwrap())
}

async fn create_additional_session(
    ctx: &authr_core::context::AuthrContext<authr_database::redb::RedbDatabase>,
    email: &str,
) -> String {
    sign_in_email(ctx, sign_in_input(email), metadata_config(), REQUEST_ORIGIN)
        .await
        .unwrap()
        .token
}

// -------------------- Get session --------------------

#[tokio::test]
async fn get_session_returns_session_and_user() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, token) = create_user_with_session(&ctx, "test@example.com").await;

    // ----- Get session
    let result = get_session(&ctx, &token).await.unwrap();

    // ----- Verify response
    let result = result.expect("session should exist");

    assert_eq!(result.session.user_id.to_string(), user_id);
    assert_eq!(result.user.email, "test@example.com");
    assert!(result.is_fresh);
}

#[tokio::test]
async fn get_session_returns_none_for_unknown_token() {
    // ----- Setup
    let ctx = create_context().await;

    // ----- Get session
    let result = get_session(&ctx, "unknown-session-token").await.unwrap();

    // ----- Verify response
    assert!(result.is_none());
}

// -------------------- List sessions --------------------

#[tokio::test]
async fn list_sessions_returns_all_active_user_sessions() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;

    let additional_token = create_additional_session(&ctx, "test@example.com").await;

    // ----- List sessions
    let sessions = list_sessions(&ctx, &user_id, &current_token).await.unwrap();

    // ----- Verify response
    assert_eq!(sessions.len(), 2);

    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap()
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap()
        .unwrap();

    assert!(
        sessions
            .iter()
            .any(|session| session.id == current_session.id)
    );
    assert!(
        sessions
            .iter()
            .any(|session| session.id == additional_session.id)
    );
}

#[tokio::test]
async fn list_sessions_rejects_invalid_current_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user_with_session(&ctx, "test@example.com").await;

    // ----- List sessions
    let result = list_sessions(&ctx, &user_id, "unknown-session-token").await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn list_sessions_rejects_session_owned_by_another_user() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user_with_session(&ctx, "test@example.com").await;

    let (_, other_token) = create_user_with_session(&ctx, "other@example.com").await;

    // ----- List sessions
    let result = list_sessions(&ctx, &user_id, &other_token).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

// -------------------- Revoke session --------------------

#[tokio::test]
async fn revoke_session_deletes_owned_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;

    let token_to_revoke = create_additional_session(&ctx, "test@example.com").await;

    // ----- Revoke session
    let revoked = revoke_session(&ctx, &user_id, &current_token, &token_to_revoke)
        .await
        .unwrap();

    // ----- Verify response
    assert!(revoked);

    let session = ctx
        .store()
        .find_session_by_token(&token_to_revoke)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[tokio::test]
async fn revoke_session_returns_false_for_unknown_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;

    // ----- Revoke session
    let revoked = revoke_session(&ctx, &user_id, &current_token, "unknown-session-token")
        .await
        .unwrap();

    // ----- Verify response
    assert!(!revoked);
}

#[tokio::test]
async fn revoke_session_does_not_revoke_another_users_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;

    let (_, other_token) = create_user_with_session(&ctx, "other@example.com").await;

    // ----- Revoke session
    let revoked = revoke_session(&ctx, &user_id, &current_token, &other_token)
        .await
        .unwrap();

    // ----- Verify response
    assert!(!revoked);

    let session = ctx
        .store()
        .find_session_by_token(&other_token)
        .await
        .unwrap();

    assert!(session.is_some());
}

#[tokio::test]
async fn revoke_session_rejects_invalid_current_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user_with_session(&ctx, "test@example.com").await;

    // ----- Revoke session
    let result = revoke_session(
        &ctx,
        &user_id,
        "unknown-session-token",
        "another-session-token",
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

// -------------------- Revoke all sessions --------------------

#[tokio::test]
async fn revoke_sessions_deletes_all_user_sessions() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;

    let additional_token = create_additional_session(&ctx, "test@example.com").await;

    // ----- Revoke sessions
    revoke_sessions(&ctx, &user_id, &current_token)
        .await
        .unwrap();

    // ----- Verify response
    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap();

    assert!(current_session.is_none());
    assert!(additional_session.is_none());
}

#[tokio::test]
async fn revoke_sessions_rejects_invalid_current_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user_with_session(&ctx, "test@example.com").await;

    // ----- Revoke sessions
    let result = revoke_sessions(&ctx, &user_id, "unknown-session-token").await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

// -------------------- Revoke other sessions --------------------

#[tokio::test]
async fn revoke_other_sessions_preserves_current_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;

    let additional_token = create_additional_session(&ctx, "test@example.com").await;

    // ----- Revoke other sessions
    revoke_other_sessions(&ctx, &user_id, &current_token)
        .await
        .unwrap();

    // ----- Verify response
    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap();

    assert!(current_session.is_some());
    assert!(additional_session.is_none());
}

#[tokio::test]
async fn revoke_other_sessions_rejects_invalid_current_session() {
    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user_with_session(&ctx, "test@example.com").await;

    // ----- Revoke other sessions
    let result = revoke_other_sessions(&ctx, &user_id, "unknown-session-token").await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}
