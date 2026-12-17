use std::{error::Error, sync::Arc};

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::auth::SIGN_IN_EMAIL_PATH,
        types::User,
    },
    common::SqlxPool,
};
use chrono::Utc;

use serde_json::json;
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    auth::sign_up_email::request_sign_up_email,
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, TEST_NAME,
        TEST_PASSWORD, create_pool,
    },
    utils::{
        integrations::MockEmailVerificationSender, log::init_tracing,
        requests::assert_error_message,
    },
};

pub async fn request_sign_in_email(
    router: &Router,
    body: serde_json::Value,
) -> (StatusCode, uniroute::HeaderMap, serde_json::Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, SIGN_IN_EMAIL_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap();

    (status, headers, body)
}

// -------------------- Successful Authentication --------------------

#[tokio::test]
async fn sign_in_email_authenticates_valid_credentials() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Authenticated user
    assert_eq!(body["user"]["email"], TEST_EMAIL);

    // Session token
    assert!(
        body["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    Ok(())
}

#[tokio::test]
async fn sign_in_email_normalizes_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": "  USER@Example.COM  ", "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Authenticated user
    assert_eq!(body["user"]["email"], TEST_EMAIL);

    Ok(())
}

// -------------------- Configuration --------------------

#[tokio::test]
async fn sign_in_email_rejects_when_email_password_auth_disabled()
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
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    Ok(())
}

// -------------------- URL Validation --------------------

#[tokio::test]
async fn sign_in_email_rejects_invalid_request_origin() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{SIGN_IN_EMAIL_PATH}"))
        .insert_header(("origin", "https://evil.example"))
        .set_json(json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_rejects_disallowed_callback_url() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "callbackURL": "https://evil.example/"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    Ok(())
}

// -------------------- Input Validation --------------------

#[tokio::test]
async fn sign_in_email_rejects_invalid_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": "not-an-email", "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_rejects_invalid_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, body) =
        request_sign_in_email(&router, json!({"email": TEST_EMAIL, "password": "short"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_returns_invalid_credentials_for_unknown_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error_message(&body);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_rejects_incorrect_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": "incorrect-password"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error_message(&body);

    Ok(())
}

// -------------------- Credential Account --------------------

#[tokio::test]
async fn sign_in_email_returns_invalid_credentials_without_credential_account()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // User without a credential account
    store.create_user(User::new(
        TEST_NAME.to_owned(),
        TEST_EMAIL.to_owned(),
        true,
        None,
    ))
    .await?;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error_message(&body);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_returns_invalid_credentials_without_password_hash()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // User with a credential account but no password hash
    let user = store
        .create_user(User::new(
            TEST_NAME.to_owned(),
            TEST_EMAIL.to_owned(),
            true,
            None,
        ))
        .await?;
    store.create_account(authr_plugins::auth::types::Account::new_credential(
        user.id,
        String::new(),
    ))
    .await?;
    let mut account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();
    account.password_hash = None;
    store.update_account(account).await?;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error_message(&body);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_returns_password_verification_error()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // Credential account with an invalid password hash
    store.create_user_with_credential(
        User::new(TEST_NAME.to_owned(), TEST_EMAIL.to_owned(), true, None),
        "not-a-valid-argon2-hash".to_owned(),
    )
    .await?;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    Ok(())
}

// -------------------- Session Creation --------------------

#[tokio::test]
async fn sign_in_email_returns_session_cookie_and_token() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, headers, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Session token
    let token = body["token"]
        .as_str()
        .expect("response should contain token");

    // Session cookie
    let cookie = headers
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .expect("session cookie should be set");
    assert!(cookie.contains("authr_session="));
    assert!(cookie.contains(token));

    Ok(())
}

#[tokio::test]
async fn sign_in_email_does_not_create_session_for_unverified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config
                .authentication
                .email_and_password
                .require_email_verification = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.send_on_sign_up = false;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, _) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Database - Session records
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert!(
        store.find_sessions_by_user_id(&user.id.to_string())
            .await?
            .is_empty()
    );

    Ok(())
}

#[tokio::test]
async fn sign_in_email_uses_requested_session_lifetime() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.session.expires_in = chrono::Duration::days(10);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "rememberMe": false}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Session lifetime
    let token = body["token"].as_str().unwrap();
    let session = store.find_session_by_token(token).await?.unwrap();
    let remaining = session.expires_at - Utc::now();
    assert!(remaining <= chrono::Duration::days(1));
    assert!(remaining > chrono::Duration::hours(23));

    Ok(())
}

#[tokio::test]
async fn sign_in_email_creates_session_for_verified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config
                .authentication
                .email_and_password
                .require_email_verification = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.send_on_sign_up = false;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    let mut user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    user.email_verified = true;
    store.update_user(user.clone()).await?;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Session token
    assert!(body["token"].as_str().is_some());

    // Database - Session records
    assert_eq!(
        store.find_sessions_by_user_id(&user.id.to_string())
            .await?
            .len(),
        1
    );

    Ok(())
}

#[tokio::test]
async fn sign_in_email_creates_session_when_verification_not_required()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config
                .authentication
                .email_and_password
                .require_email_verification = false;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.send_on_sign_up = false;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let sessions_before = store
        .find_sessions_by_user_id(&user.id.to_string())
        .await?
        .len();

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Session token
    let token = body["token"]
        .as_str()
        .expect("response should contain token");

    // Database - Session records
    let sessions = store.find_sessions_by_user_id(&user.id.to_string()).await?;

    assert_eq!(sessions.len(), sessions_before + 1);

    let session = store
        .find_session_by_token(token)
        .await?
        .expect("newly created session should be stored");

    assert_eq!(session.user_id, user.id);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_records_request_metadata() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{BASE_PATH}{SIGN_IN_EMAIL_PATH}"))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .insert_header(("user-agent", "Authr Sign-In Test"))
        .set_json(json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}));

    let response = call_service(&router, request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = read_body_json(response).await.unwrap();
    let token = body["token"].as_str().unwrap();

    // ----- Verify

    // Database - Session metadata
    let session = store.find_session_by_token(token).await?.unwrap();
    assert_eq!(session.user_agent.as_deref(), Some("Authr Sign-In Test"));

    Ok(())
}

#[tokio::test]
async fn sign_in_email_uses_remember_me_default() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.session.expires_in = chrono::Duration::days(10);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Session lifetime
    let token = body["token"].as_str().unwrap();
    let session = store.find_session_by_token(token).await?.unwrap();
    let remaining = session.expires_at - Utc::now();
    assert!(remaining > chrono::Duration::days(1));
    assert!(remaining <= chrono::Duration::days(10));

    Ok(())
}

// -------------------- Email Verification --------------------

#[tokio::test]
async fn sign_in_email_rejects_unverified_email_when_verification_required()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config
                .authentication
                .email_and_password
                .require_email_verification = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.send_on_sign_up = false;
        })
        .build()
        .await?;
    let (status, _, _) = request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    Ok(())
}

#[tokio::test]
async fn sign_in_email_sends_verification_when_configured()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config
                .authentication
                .email_and_password
                .require_email_verification = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.send_on_sign_up = false;
            config.authentication.email_verification.send_on_sign_in = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let (status, _, _) = request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    // Email delivery
    let sent = sender.sent().expect("verification email should be sent");
    assert_eq!(sent.email, TEST_EMAIL);
    assert!(sent.url.contains(&sent.token));

    Ok(())
}

#[tokio::test]
async fn sign_in_email_removes_verification_when_delivery_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config
                .authentication
                .email_and_password
                .require_email_verification = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.send_on_sign_up = false;
            config.authentication.email_verification.send_on_sign_in = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    // ----- Execute
    let (status, _, _) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // Email delivery
    let sent = sender
        .sent()
        .expect("sender should receive attempted email");

    // Database - Verification record
    assert!(
        store.find_verification_by_identifier(&format!("email-verification:{}", sent.token))
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn sign_in_email_returns_delivery_error_when_verification_email_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config
                .authentication
                .email_and_password
                .require_email_verification = true;
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.send_on_sign_up = false;
            config.authentication.email_verification.send_on_sign_in = true;
            config.authentication.email_verification.sender = Some(sender);
        })
        .build()
        .await?;

    let (status, _, _) = request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    assert_eq!(status, StatusCode::OK);

    // ----- Execute
    let (status, _, _) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn sign_in_email_propagates_database_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    request_sign_up_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    store.pool().close().await;

    // ----- Execute
    let (status, _, body) = request_sign_in_email(
        &router,
        json!({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    Ok(())
}
