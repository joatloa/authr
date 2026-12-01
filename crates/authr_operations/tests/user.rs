use std::sync::Arc;

use chrono::{Duration, Utc};
use url::Url;

use authr_common::types::Verification;
use authr_core::{config::AuthrConfig, error::AuthrCoreError};
use authr_operations::user::{
    DeleteUserCallbackInput, DeleteUserInput, DeleteUserResult, UpdateUserInput,
    VERIFICATION_PREFIX_DELETE_USER, delete_user, delete_user_callback, update_user,
};

mod common;
use crate::common::{
    REQUEST_ORIGIN, TEST_EMAIL, TEST_PASSWORD, create_context, create_context_with,
    create_context_with_deletion, create_context_with_deletion_sender, create_database,
    create_user_with_credential, integrations::MockDeleteAccountVerificationSender,
    log::init_tracing,
};

// -------------------- Update User --------------------

#[tokio::test]
async fn update_user_updates_name() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Update user
    let updated_name = "Updated Name".to_string();

    let updated = update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: Some(updated_name.clone()),
            image: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(updated.name, updated_name);
    assert_eq!(updated.email, user.email);

    // ----- Verify persisted user
    let stored = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored.name, updated_name);
}

#[tokio::test]
async fn update_user_updates_image() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Update user
    let updated_image = Some("https://example.com/avatar.png".to_string());

    let updated = update_user(
        &ctx,
        UpdateUserInput {
            user_id: user.id.to_string(),
            name: None,
            image: Some(updated_image.clone()),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(updated.image, updated_image);

    // ----- Verify persisted user
    let stored = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored.image, updated_image);
}

#[tokio::test]
async fn update_user_clears_image() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Update user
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

    // ----- Verify persisted user
    let stored = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored.image, None);
}

#[tokio::test]
async fn update_user_rejects_empty_update() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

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
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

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
    let ctx = create_context().await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
}

#[tokio::test]
async fn delete_user_rejects_unknown_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: "unknown-session-token".to_string(),
            password: Some(TEST_PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn delete_user_rejects_session_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (another_user, another_session, _) =
        create_user_with_credential(&ctx, "another@example.com", false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: another_session.token,
            password: Some(TEST_PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));

    // ----- Verify Store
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
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));

    // ----- Verify Store
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_rejects_incorrect_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some("incorrect-password".to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));

    // ----- Verify Store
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
    let ctx = create_context_with_deletion().await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(
                "a".repeat(
                    ctx.config()
                        .authentication
                        .email_and_password
                        .max_password_length
                        + 1,
                ),
            ),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));

    // ----- Verify Store
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_deletes_user_and_related_records_with_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Ok(DeleteUserResult::Deleted)));

    // ----- Verify Store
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
    let ctx = create_context_with_deletion().await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Delete user
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: None,
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Ok(DeleteUserResult::Deleted)));

    // ----- Verify Store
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
async fn delete_user_sends_verification_email_when_sender_is_configured() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token.clone(),
            password: Some(TEST_PASSWORD.to_string()),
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

    let delete_url = Url::parse(&sent.url).unwrap();
    assert_eq!(delete_url.origin().ascii_serialization(), REQUEST_ORIGIN);
    assert_eq!(delete_url.path(), "/api/auth/delete-user/callback");

    let query: std::collections::HashMap<_, _> = delete_url.query_pairs().into_owned().collect();
    assert_eq!(query.get("token"), Some(&sent.token));
    assert_eq!(
        query.get("callbackURL").map(String::as_str),
        Some("https://app.example.com/account-deleted")
    );
    assert!(!sent.token.is_empty());

    // ----- Verify pending verification was stored
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", sent.token);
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
            .find_session_by_token(&session.token)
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
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_string()),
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
    let delete_url = Url::parse(&sent.url).unwrap();

    assert!(
        delete_url
            .query_pairs()
            .all(|(key, _)| key != "callbackURL")
    );

    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", sent.token);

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

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let callback_url = "https://app.example.com/account-deleted";

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_string()),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: Some(callback_url.to_string()),
        },
    )
    .await
    .unwrap();

    assert!(matches!(result, DeleteUserResult::VerificationEmailSent));

    let sent = sender.sent().unwrap();

    // ----- Complete deletion
    let callback_result = delete_user_callback(
        &ctx,
        DeleteUserCallbackInput {
            user_id: user.id.to_string(),
            token: sent.token.clone(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(callback_url.to_owned()),
        },
    )
    .await
    .unwrap();

    assert_eq!(callback_result.callback_url.as_deref(), Some(callback_url));

    // ----- Verify verification was consumed
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", sent.token);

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
    let ctx = create_context_with_deletion().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Complete deletion
    let result = delete_user_callback(
        &ctx,
        DeleteUserCallbackInput {
            user_id: user.id.to_string(),
            token: "invalid-token".to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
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
    let ctx = create_context_with_deletion().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = "expired-token";

    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{token}");

    let value = user.id.to_string();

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
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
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

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (another_user, _, _) =
        create_user_with_credential(&ctx, "another@example.com", false).await;

    // ----- Request deletion for first user
    delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_string()),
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
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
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

// ----- Delete User Request Origin and Callback URL

#[tokio::test]
async fn delete_user_rejects_disallowed_callback_url_before_sending_email() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("https://untrusted.example.net/deleted".to_owned()),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
    assert!(sender.sent().is_none());
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_callback_rejects_disallowed_callback_without_consuming_token() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
        },
    )
    .await
    .unwrap();

    let sent = sender.sent().expect("deletion email should be sent");
    let identifier = format!("delete-user:{}", sent.token);

    // ----- Complete deletion with an untrusted callback
    let result = delete_user_callback(
        &ctx,
        DeleteUserCallbackInput {
            user_id: user.id.to_string(),
            token: sent.token,
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("https://untrusted.example.net/after-delete".to_owned()),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));

    // ----- Verify token and user remain
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn delete_user_rejects_malformed_request_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request deletion
    let result = delete_user(
        &ctx,
        DeleteUserInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            password: Some(TEST_PASSWORD.to_owned()),
            request_origin: "not a URL".to_owned(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidRequestOrigin)));
    assert!(
        ctx.store()
            .find_user_by_id(&user.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}
