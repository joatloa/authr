use authr_core::error::AuthrCoreError;
use authr_operations::session::{
    get_session, list_sessions, revoke_other_sessions, revoke_session, revoke_sessions,
};

mod common;

use crate::common::{
    TEST_EMAIL, create_additional_session, create_context, create_user_with_credential,
    log::init_tracing,
};

// -------------------- Get session --------------------

#[tokio::test]
async fn get_session_returns_session_and_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Get session
    let result = get_session(&ctx, &session.token).await.unwrap();

    // ----- Verify response
    let result = result.expect("session should exist");

    assert_eq!(result.session.user_id, user.id);
    assert_eq!(result.user.email, TEST_EMAIL);
    assert!(result.is_fresh);
}

#[tokio::test]
async fn get_session_returns_none_for_unknown_token() {
    init_tracing();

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
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let additional_token = create_additional_session(&ctx, TEST_EMAIL).await;

    // ----- List sessions
    let sessions = list_sessions(&ctx, &user.id.to_string(), &session.token)
        .await
        .unwrap();

    // ----- Verify response
    assert_eq!(sessions.len(), 2);

    // ----- Verify Store
    let current_session = ctx
        .store()
        .find_session_by_token(&session.token)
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
async fn list_sessions_rejects_invalid_current_session_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- List sessions
    let result = list_sessions(&ctx, &user.id.to_string(), "unknown-session-token").await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn list_sessions_rejects_session_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (_, another_session, _) =
        create_user_with_credential(&ctx, "other@example.com", false).await;

    // ----- List sessions
    let result = list_sessions(&ctx, &user.id.to_string(), &another_session.token).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

// -------------------- Revoke session --------------------

#[tokio::test]
async fn revoke_session_deletes_owned_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let token_to_revoke = create_additional_session(&ctx, TEST_EMAIL).await;

    // ----- Revoke session
    let revoked = revoke_session(&ctx, &user.id.to_string(), &session.token, &token_to_revoke)
        .await
        .unwrap();

    // ----- Verify response
    assert!(revoked);

    // ----- Verify Store
    let session = ctx
        .store()
        .find_session_by_token(&token_to_revoke)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[tokio::test]
async fn revoke_session_returns_false_for_unknown_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Revoke session
    let revoked = revoke_session(
        &ctx,
        &user.id.to_string(),
        &session.token,
        "unknown-session-token",
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(!revoked);
}

#[tokio::test]
async fn revoke_session_does_not_revoke_another_users_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (_, another_session, _) =
        create_user_with_credential(&ctx, "other@example.com", false).await;

    // ----- Revoke session
    let revoked = revoke_session(
        &ctx,
        &user.id.to_string(),
        &session.token,
        &another_session.token,
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(!revoked);

    // ----- Verify Store
    let session = ctx
        .store()
        .find_session_by_token(&another_session.token)
        .await
        .unwrap();

    assert!(session.is_some());
}

#[tokio::test]
async fn revoke_session_rejects_invalid_current_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Revoke session
    let result = revoke_session(
        &ctx,
        &user.id.to_string(),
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
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let additional_token = create_additional_session(&ctx, TEST_EMAIL).await;

    // ----- Revoke sessions
    revoke_sessions(&ctx, &user.id.to_string(), &session.token)
        .await
        .unwrap();

    // ----- Verify Store
    let current_session = ctx
        .store()
        .find_session_by_token(&session.token)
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
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Revoke sessions
    let result = revoke_sessions(&ctx, &user.id.to_string(), "unknown-session-token").await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

// -------------------- Revoke other sessions --------------------

#[tokio::test]
async fn revoke_other_sessions_preserves_current_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let additional_token = create_additional_session(&ctx, TEST_EMAIL).await;

    // ----- Revoke other sessions
    revoke_other_sessions(&ctx, &user.id.to_string(), &session.token)
        .await
        .unwrap();

    // ----- Verify Store
    let current_session = ctx
        .store()
        .find_session_by_token(&session.token)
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
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Revoke other sessions
    let result = revoke_other_sessions(&ctx, &user.id.to_string(), "unknown-session-token").await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}
