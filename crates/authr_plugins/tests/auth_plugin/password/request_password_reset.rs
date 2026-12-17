use std::{error::Error, sync::Arc};

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        handlers::password::REQUEST_PASSWORD_RESET_PATH,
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
    utils::{fixtures::seed_user, integrations::MockPasswordResetSender, log::init_tracing},
};

pub async fn request_request_password_reset(router: &Router, body: Value) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, REQUEST_PASSWORD_RESET_PATH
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
async fn request_password_reset_creates_verification_and_sends_email()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, body) =
        request_request_password_reset(&router, json!({"email": TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Email
    let sent = sender.sent().expect("reset email should be sent");
    assert_eq!(sent.user.id, user.id);

    // Database - Verification record
    let verification = store
        .find_verification_by_identifier(&format!("reset-password:{}", sent.token))
        .await?
        .unwrap();
    assert_eq!(verification.value, user.id.to_string());

    Ok(())
}

#[tokio::test]
async fn request_password_reset_normalizes_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, _) =
        request_request_password_reset(&router, json!({"email": "  USER@EXAMPLE.COM  "})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Email
    assert_eq!(sender.sent().unwrap().user.id, user.id);

    Ok(())
}

#[tokio::test]
async fn request_password_reset_returns_generic_success_for_unknown_email()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;

    // ----- Execute
    let (status, body) =
        request_request_password_reset(&router, json!({"email": "unknown@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    Ok(())
}

#[tokio::test]
async fn request_password_reset_returns_generic_success_for_existing_email()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, body) =
        request_request_password_reset(&router, json!({"email": TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Email
    assert!(sender.sent().is_some());

    Ok(())
}

#[tokio::test]
async fn request_password_reset_stores_verification_with_expiration()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    request_request_password_reset(&router, json!({"email": TEST_EMAIL})).await;

    // ----- Verify

    // Database - Verification record
    let token = sender.sent().unwrap().token;
    let verification = store
        .find_verification_by_identifier(&format!("reset-password:{token}"))
        .await?
        .unwrap();

    assert_eq!(verification.value, user.id.to_string());
    assert!(verification.expires_at > Utc::now());
    assert!(verification.expires_at <= Utc::now() + Duration::hours(1));

    Ok(())
}

#[tokio::test]
async fn request_password_reset_builds_reset_url() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    request_request_password_reset(
        &router,
        json!({"email": TEST_EMAIL, "redirectTo": "https://app.example.com/after"}),
    )
    .await;

    // ----- Verify

    // Email
    let sent = sender.sent().unwrap();
    assert!(sent.url.contains(&sent.token));
    assert!(sent.url.contains("https%3A%2F%2Fapp.example.com%2Fafter"));

    Ok(())
}

#[tokio::test]
async fn request_password_reset_removes_verification_when_delivery_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::failing());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, _) = request_request_password_reset(&router, json!({"email": TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification record
    let token = sender.sent().unwrap().token;
    assert!(
        store.find_verification_by_identifier(&format!("reset-password:{token}"))
            .await?
            .is_none()
    );

    Ok(())
}

// -------------------- Feature Validation --------------------

#[tokio::test]
async fn request_password_reset_rejects_disabled_email_password_auth()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.enabled = false;
            config.authentication.password_reset.sender =
                Some(Arc::new(MockPasswordResetSender::new()));
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_request_password_reset(&router, json!({"email": TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn request_password_reset_rejects_disabled_password_reset()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.enabled = false;
            config.authentication.password_reset.sender =
                Some(Arc::new(MockPasswordResetSender::new()));
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_request_password_reset(&router, json!({"email": TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn request_password_reset_requires_sender() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_request_password_reset(&router, json!({"email": TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

// -------------------- Request Validation --------------------

#[tokio::test]
async fn request_password_reset_rejects_invalid_email() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) =
        request_request_password_reset(&router, json!({"email": "not-an-email"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn request_password_reset_rejects_invalid_request_origin()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, REQUEST_PASSWORD_RESET_PATH
        ))
        .insert_header(("origin", "https://evil.example"))
        .set_json(json!({"email": TEST_EMAIL}));
    let status = call_service(&router, request).await.unwrap().status();

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn request_password_reset_rejects_disallowed_redirect_url()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_request_password_reset(
        &router,
        json!({"email": TEST_EMAIL, "redirectTo": "https://evil.example/"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

// -------------------- Enumeration Protection --------------------

#[tokio::test]
async fn request_password_reset_performs_dummy_verification_lookup()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.password_reset.sender = Some(sender.clone())
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _) =
        request_request_password_reset(&router, json!({"email": "unknown@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Dummy verification record
    assert!(
        store.find_verification_by_identifier("dummy-reset-password-token")
            .await?
            .is_none()
    );

    Ok(())
}
