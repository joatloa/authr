use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::password::RESET_PASSWORD_PATH,
        types::Verification,
    },
    common::SqlxPool,
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, create_pool,
    },
    utils::{
        fixtures::{seed_credential_account, seed_password_reset_token, seed_session, seed_user},
        log::init_tracing,
    },
};

// -------------------- Request Helpers --------------------

pub async fn request_reset_password(
    router: &Router,
    body: Value,
    query: &str,
) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}?{query}",
            BACKEND_ORIGIN, BASE_PATH, RESET_PASSWORD_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}

// -------------------- Successful Cases --------------------

#[tokio::test]
async fn reset_password_updates_password_with_body_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    seed_password_reset_token(
        store,
        "body-token",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, body) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "body-token"}),
        "",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Database - Verification
    assert!(
        store
            .find_verification_by_identifier("reset-password:body-token")
            .await?
            .is_none()
    );

    // Database - Password
    let account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();
    assert_ne!(account.password_hash.as_deref(), Some("new-password-123"));

    Ok(())
}

#[tokio::test]
async fn reset_password_updates_password_with_query_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    seed_password_reset_token(
        store,
        "query-token",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123"}),
        "token=query-token",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification
    assert!(
        store
            .find_verification_by_identifier("reset-password:query-token")
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn reset_password_prefers_body_token_over_query_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    seed_password_reset_token(
        store,
        "body-preferred",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;
    seed_password_reset_token(
        store,
        "query-ignored",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "body-preferred"}),
        "token=query-ignored",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification
    assert!(
        store
            .find_verification_by_identifier("reset-password:body-preferred")
            .await?
            .is_none()
    );
    assert!(
        store
            .find_verification_by_identifier("reset-password:query-ignored")
            .await?
            .is_some()
    );

    Ok(())
}

#[tokio::test]
async fn reset_password_hashes_new_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    seed_password_reset_token(
        store,
        "hash-token",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "hash-token"}),
        "",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Password
    let account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();
    let hash = account.password_hash.unwrap();
    assert_ne!(hash, "new-password-123");
    assert!(hash.starts_with("$argon2"));

    Ok(())
}

#[tokio::test]
async fn reset_password_consumes_verification() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    seed_password_reset_token(
        store,
        "consume-token",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "consume-token"}),
        "",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification
    assert!(
        store
            .find_verification_by_identifier("reset-password:consume-token")
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn reset_password_revokes_sessions_when_configured()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    seed_session(store, &user).await;
    seed_password_reset_token(
        store,
        "revoke-token",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "revoke-token"}),
        "",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Sessions
    assert!(
        store
            .find_sessions_by_user_id(&user.id.to_string())
            .await?
            .is_empty()
    );

    Ok(())
}

#[tokio::test]
async fn reset_password_preserves_sessions_when_revocation_disabled()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.revoke_sessions = false;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    seed_session(store, &user).await;
    seed_password_reset_token(
        store,
        "preserve-token",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "preserve-token"}),
        "",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Sessions
    assert_eq!(
        store
            .find_sessions_by_user_id(&user.id.to_string())
            .await?
            .len(),
        1
    );

    Ok(())
}

// -------------------- Configuration Validation --------------------

#[tokio::test]
async fn reset_password_rejects_disabled_email_password_auth()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.enabled = false;
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "token"}),
        "",
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn reset_password_rejects_disabled_password_reset() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.enabled = false;
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "token"}),
        "",
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

// -------------------- Request Validation --------------------

#[tokio::test]
async fn reset_password_rejects_missing_token() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) =
        request_reset_password(&router, json!({"newPassword": "new-password-123"}), "").await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn reset_password_rejects_invalid_new_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "short", "token": "token"}),
        "",
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

// -------------------- Token and Account Validation --------------------

#[tokio::test]
async fn reset_password_rejects_unknown_token() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "unknown"}),
        "",
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn reset_password_rejects_expired_token() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    store
        .create_verification(Verification::new(
            "reset-password:expired".to_owned(),
            user.id.to_string(),
            Utc::now() - Duration::seconds(1),
        ))
        .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "expired"}),
        "",
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn reset_password_rejects_missing_user() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_password_reset_token(
        store,
        "missing-user",
        "00000000-0000-0000-0000-000000000000",
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "missing-user"}),
        "",
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn reset_password_rejects_missing_credential_account()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_password_reset_token(
        store,
        "missing-account",
        &user.id.to_string(),
        Duration::minutes(5),
    )
    .await?;

    // ----- Execute
    let (status, _) = request_reset_password(
        &router,
        json!({"newPassword": "new-password-123", "token": "missing-account"}),
        "",
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}
