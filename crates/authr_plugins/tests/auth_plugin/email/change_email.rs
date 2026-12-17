use std::{error::Error, sync::Arc};

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        cookies::SESSION_COOKIE_NAME,
        database::operations::AuthDatabaseOperations,
        handlers::email::{
            CHANGE_EMAIL_PATH, EMAIL_CHANGE_CONFIRMATION, EMAIL_CHANGE_VERIFICATION,
            VERIFICATION_PREFIX_EMAIL,
        },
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
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, create_pool,
    },
    utils::{
        fixtures::{seed_session, seed_user},
        integrations::{MockChangeEmailSender, MockEmailVerificationSender},
        log::init_tracing,
    },
};

pub async fn request_change_email(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, CHANGE_EMAIL_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("{SESSION_COOKIE_NAME}={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}

// -------------------- Successful Cases --------------------

#[tokio::test]
async fn change_email_updates_unverified_user_without_verification()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config
                .authentication
                .email_change
                .update_without_verification = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_change_email(
        &router,
        Some(&token),
        json!({"newEmail":"  NEW@EXAMPLE.COM "}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Email updated");
    assert_eq!(body["user"]["email"], "new@example.com");

    // Database - User record
    assert_eq!(
        store.find_user_by_id(&user.id.to_string())
            .await?
            .unwrap()
            .email,
        "new@example.com"
    );

    Ok(())
}

#[tokio::test]
async fn change_email_sends_verification_after_immediate_update_when_available()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config
                .authentication
                .email_change
                .update_without_verification = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Email - Verification delivery
    let sent = sender.sent().unwrap();
    assert_eq!(sent.email, "new@example.com");

    // Database - Verification record
    assert!(
        store.find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
            .await?
            .is_some()
    );

    Ok(())
}

#[tokio::test]
async fn change_email_returns_updated_user_for_immediate_change()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config
                .authentication
                .email_change
                .update_without_verification = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_change_email(
        &router,
        Some(&token),
        json!({"newEmail":"updated@example.com"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Email updated");
    assert_eq!(body["user"]["email"], "updated@example.com");

    Ok(())
}

#[tokio::test]
async fn change_email_sends_verification_to_new_address() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Verification email sent");
    assert!(body["user"].is_null());

    // Email - Verification delivery
    assert_eq!(sender.sent().unwrap().email, "new@example.com");

    Ok(())
}

#[tokio::test]
async fn change_email_stores_email_change_verification_payload()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Database - Verification payload
    let sent = sender.sent().unwrap();
    let verification = store
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await?
        .unwrap();
    let payload: Value = serde_json::from_str(&verification.value)?;

    assert_eq!(payload["request_type"], EMAIL_CHANGE_VERIFICATION);
    assert_eq!(payload["user_id"], user.id.to_string());
    assert_eq!(payload["current_email"], TEST_EMAIL);
    assert_eq!(payload["new_email"], "new@example.com");

    Ok(())
}

#[tokio::test]
async fn change_email_sends_confirmation_to_current_address_for_verified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let change_sender = Arc::new(MockChangeEmailSender::new());
    let verify_sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_change.sender = Some(change_sender.clone());
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(verify_sender);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let mut user = seed_user(store, TEST_EMAIL).await;
    user.email_verified = true;
    let user = store.update_user(user).await?.unwrap();
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Email - Change confirmation delivery
    let sent = change_sender.sent().unwrap();
    assert_eq!(sent.user.email, TEST_EMAIL);
    assert_eq!(sent.new_email, "new@example.com");

    Ok(())
}

#[tokio::test]
async fn change_email_creates_confirmation_verification_for_verified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let change_sender = Arc::new(MockChangeEmailSender::new());
    let verify_sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_change.sender = Some(change_sender.clone());
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(verify_sender);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let mut user = seed_user(store, TEST_EMAIL).await;
    user.email_verified = true;
    let user = store.update_user(user).await?.unwrap();
    let token = seed_session(store, &user).await;

    // ----- Execute
    let _ =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Database - Verification payload
    let sent = change_sender.sent().unwrap();
    let verification = store
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await?
        .unwrap();
    let payload: Value = serde_json::from_str(&verification.value)?;

    assert_eq!(payload["request_type"], EMAIL_CHANGE_CONFIRMATION);

    Ok(())
}

#[tokio::test]
async fn change_email_returns_verification_sent_response()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Verification email sent");
    assert!(body["user"].is_null());

    Ok(())
}

#[tokio::test]
async fn change_email_removes_verification_when_delivery_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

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
async fn change_email_rejects_disabled_feature() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn change_email_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, None, json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn change_email_rejects_invalid_new_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":"not-an-email"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn change_email_rejects_unchanged_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config
                .authentication
                .email_change
                .update_without_verification = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":TEST_EMAIL})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn change_email_returns_generic_success_when_new_email_already_exists()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let _other = seed_user(store, "taken@example.com").await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_change_email(
        &router,
        Some(&token),
        json!({"newEmail":"taken@example.com"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);
    assert!(body.get("user").is_none());

    Ok(())
}

// -------------------- Email Sender Configuration --------------------

#[tokio::test]
async fn change_email_requires_verification_sender_for_unverified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn change_email_requires_sender_for_verified_user() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_change.enabled = true;
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let mut user = seed_user(store, TEST_EMAIL).await;
    user.email_verified = true;
    let user = store.update_user(user).await?.unwrap();
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_change_email(&router, Some(&token), json!({"newEmail":"new@example.com"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}
