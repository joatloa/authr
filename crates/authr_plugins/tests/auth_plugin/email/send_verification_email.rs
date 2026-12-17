use std::{error::Error, sync::Arc};

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        handlers::email::{SEND_VERIFICATION_EMAIL_PATH, VERIFICATION_PREFIX_EMAIL},
    },
    common::SqlxPool,
};
use serde_json::{Value, json};
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, CALLBACK_URL, FRONTEND_ORIGIN, TEST_EMAIL,
        create_pool,
    },
    utils::{fixtures::seed_user, integrations::MockEmailVerificationSender, log::init_tracing},
};

pub async fn request_send_verification_email(router: &Router, body: Value) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, SEND_VERIFICATION_EMAIL_PATH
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
async fn send_verification_email_sends_email_for_unverified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, body) =
        request_send_verification_email(&router, json!({"email":TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Email - Verification delivery
    assert_eq!(sender.sent().unwrap().email, TEST_EMAIL);

    Ok(())
}

#[tokio::test]
async fn send_verification_email_normalizes_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, _) =
        request_send_verification_email(&router, json!({"email":"  USER@EXAMPLE.COM  "})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Email - Verification delivery
    assert_eq!(sender.sent().unwrap().email, TEST_EMAIL);

    Ok(())
}

#[tokio::test]
async fn send_verification_email_returns_generic_success_for_unknown_email()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;

    // ----- Execute
    let (status, body) =
        request_send_verification_email(&router, json!({"email":"unknown@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Email - No verification email sent
    assert!(sender.sent().is_none());

    Ok(())
}

#[tokio::test]
async fn send_verification_email_returns_generic_success_for_verified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let mut user = seed_user(store, TEST_EMAIL).await;
    user.email_verified = true;
    store.update_user(user).await?;

    // ----- Execute
    let (status, body) =
        request_send_verification_email(&router, json!({"email":TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Email - No verification email sent
    assert!(sender.sent().is_none());

    Ok(())
}

#[tokio::test]
async fn send_verification_email_stores_verification_with_expiration()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let before = chrono::Utc::now();

    // ----- Execute
    let (status, _) = request_send_verification_email(&router, json!({"email":TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification record
    let sent = sender.sent().unwrap();
    let verification = store
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await?
        .unwrap();

    assert_eq!(verification.value, user.id.to_string());
    assert!(verification.expires_at > before);

    Ok(())
}

#[tokio::test]
async fn send_verification_email_builds_callback_url() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, _) = request_send_verification_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "callbackURL": CALLBACK_URL
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Email - Verification callback URL
    let url = sender.sent().unwrap().url;
    assert!(url.contains(BASE_PATH));
    assert!(url.contains("token="));
    assert!(url.contains("callbackURL="));

    Ok(())
}

#[tokio::test]
async fn send_verification_email_removes_verification_when_delivery_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    seed_user(store, TEST_EMAIL).await;

    // ----- Execute
    let (status, body) =
        request_send_verification_email(&router, json!({"email":TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Database - Verification record
    let sent = sender.sent().unwrap();
    assert!(
        store.find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
            .await?
            .is_none()
    );

    Ok(())
}

// -------------------- Configuration and Validation --------------------

#[tokio::test]
async fn send_verification_email_rejects_disabled_feature()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_send_verification_email(&router, json!({"email":TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn send_verification_email_requires_sender() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_send_verification_email(&router, json!({"email":TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn send_verification_email_rejects_invalid_email() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender);
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_send_verification_email(&router, json!({"email":"bad"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn send_verification_email_rejects_disallowed_callback_url()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender);
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_send_verification_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "callbackURL": "https://evil.example/"
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}
