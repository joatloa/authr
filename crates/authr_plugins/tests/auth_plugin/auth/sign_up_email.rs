use std::{error::Error, sync::Arc};

use authr_core::AuthrPool;
use authr_plugins::{
    auth::{database::operations::AuthDatabaseOperations, handlers::auth::SIGN_UP_EMAIL_PATH},
    common::SqlxPool,
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    auth::verification_config,
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, TEST_NAME,
        TEST_PASSWORD, create_pool,
    },
    utils::{
        fixtures::seed_user,
        integrations::MockEmailVerificationSender,
        log::init_tracing,
        pool::{account_count, email_verification_count, session_count, user_count},
        requests::{error_message, set_cookie},
    },
};

pub async fn sign_up_email(router: &Router, body: Value) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, SIGN_UP_EMAIL_PATH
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

// -------------------- Successful Registration --------------------

#[tokio::test]
async fn sign_up_email_creates_user_and_credential_account()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], TEST_EMAIL);
    assert!(body["user"]["id"].is_string());

    // Database - User record
    let user = pool
        .find_user_by_email(TEST_EMAIL)
        .await?
        .expect("user should exist in the database");

    assert_eq!(user.email, TEST_EMAIL);

    // Database - Credential account record
    let accounts = pool.find_accounts_by_user_id(&user.id.to_string()).await?;

    let account = accounts
        .iter()
        .find(|account| account.provider_id == "credential")
        .expect("credential account should exist");

    assert_eq!(account.user_id.to_string(), body["user"]["id"]);
    assert_ne!(account.password_hash.as_deref(), Some(TEST_PASSWORD));
    assert!(
        account
            .password_hash
            .as_deref()
            .is_some_and(|s| s.starts_with("$argon2"))
    );

    Ok(())
}

#[tokio::test]
async fn sign_up_email_normalizes_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": "  USER@Example.COM  ",
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["user"]["email"], "user@example.com");

    // Database - User email
    let user = pool
        .find_user_by_email("user@example.com")
        .await?
        .expect("normalized user should exist");
    assert_eq!(user.email, "user@example.com");

    Ok(())
}

#[tokio::test]
async fn sign_up_email_trims_name() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": "  Alice Example  "
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["user"]["name"], "Alice Example");

    // Database - User name
    let user = pool
        .find_user_by_email(TEST_EMAIL)
        .await?
        .expect("user should exist");
    assert_eq!(user.name, "Alice Example");

    Ok(())
}

#[tokio::test]
async fn sign_up_email_preserves_optional_image() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME,
            "image": "https://example.com/avatar.png"
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["user"]["image"], "https://example.com/avatar.png");

    // Database - User image
    let user = pool
        .find_user_by_email(TEST_EMAIL)
        .await?
        .expect("user should exist");
    assert_eq!(
        user.image.as_deref(),
        Some("https://example.com/avatar.png")
    );

    Ok(())
}

// -------------------- Configuration and Input Validation --------------------

#[tokio::test]
async fn sign_up_email_rejects_when_email_password_auth_disabled()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.enabled = false;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_message(&body), "Sign up is disabled");

    // Database - User record
    assert_eq!(user_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_rejects_when_sign_up_disabled() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.disable_sign_up = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_message(&body), "Sign up is disabled");

    // Database - User record
    assert_eq!(user_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_rejects_invalid_request_origin() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{SIGN_UP_EMAIL_PATH}"))
        .insert_header(("origin", "https://evil.example"))
        .set_json(json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Database - User record
    assert_eq!(user_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_rejects_disallowed_callback_url() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME,
            "callbackURL": "https://evil.example/after-signup"
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error_message(&response), "Invalid callback URL");

    // Database - User record
    assert_eq!(user_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_rejects_invalid_email() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": "not-an-email",
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error_message(&response), "Invalid email");

    // Database - User record
    assert_eq!(user_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_rejects_invalid_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": "short",
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error_message(&response), "Invalid password");

    // Database - User record
    assert_eq!(user_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_rejects_invalid_name() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": "   "
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error_message(&response), "Invalid name");

    // Database - User record
    assert_eq!(user_count(&pool).await?, 0);

    Ok(())
}

// -------------------- Duplicate Registration --------------------

#[tokio::test]
async fn sign_up_email_returns_user_already_exists_for_duplicate_email()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    seed_user(&pool, TEST_EMAIL).await;

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_message(&body), "User already exists");

    // Database - User record
    assert_eq!(user_count(&pool).await?, 1);

    // Database - Credential account record
    assert_eq!(account_count(&pool).await?, 1);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_returns_generic_response_for_duplicate_email()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.auto_sign_in = false;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["token"], Value::Null);
    assert_eq!(body["user"]["email"], TEST_EMAIL);

    // Database - User record
    assert_eq!(user_count(&pool).await?, 1);

    // Database - Credential account record
    assert_eq!(account_count(&pool).await?, 1);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_hashes_password_for_duplicate_email_response()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.auto_sign_in = false;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    seed_user(&pool, TEST_EMAIL).await;
    let user = pool
        .find_user_by_email(TEST_EMAIL)
        .await?
        .expect("seeded user should exist");
    let accounts = pool.find_accounts_by_user_id(&user.id.to_string()).await?;
    let original_hash = accounts
        .iter()
        .find(|account| account.provider_id == "credential")
        .and_then(|account| account.password_hash.clone())
        .expect("credential account should have a password hash");

    // ----- Execute
    let (status, _, _) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Credential account password hash
    let user = pool
        .find_user_by_email(TEST_EMAIL)
        .await?
        .expect("user should exist");
    let accounts = pool.find_accounts_by_user_id(&user.id.to_string()).await?;
    let stored_hash = accounts
        .iter()
        .find(|account| account.provider_id == "credential")
        .and_then(|account| account.password_hash.as_deref())
        .expect("credential account should have a password hash");
    assert_eq!(stored_hash, original_hash);

    // Database - User record
    assert_eq!(user_count(&pool).await?, 1);

    Ok(())
}

// -------------------- Email Verification --------------------

#[tokio::test]
async fn sign_up_email_requires_verification_sender_when_sending_verification()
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
            config.authentication.email_verification.send_on_sign_up = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        error_message(&body),
        "Email verification sender is not configured"
    );

    // Database - User record
    assert_eq!(user_count(&pool).await?, 1);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_creates_verification_when_required()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let sender_config = sender.clone();

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(verification_config(Some(sender_config), true))
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["token"], Value::Null);

    // Email delivery
    let sent = sender.sent().expect("verification email should be sent");
    assert_eq!(sent.email, TEST_EMAIL);
    assert!(!sent.token.is_empty());
    assert!(sent.url.contains(&sent.token));

    // Database - Email verification record
    assert_eq!(email_verification_count(&pool, &sent.token).await?, 1);

    // Database - Credential account record
    assert_eq!(account_count(&pool).await?, 1);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_does_not_send_verification_when_disabled()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let sender_config = sender.clone();

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(verification_config(Some(sender_config), false))
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["token"], Value::Null);

    // Email delivery
    assert!(sender.sent().is_none());

    // Database - User record
    assert_eq!(user_count(&pool).await?, 1);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_removes_verification_when_email_delivery_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());
    let sender_config = sender.clone();

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(verification_config(Some(sender_config), true))
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error_message(&body), "Failed to send verification email");

    // Database - Email verification record
    let token = sender.sent().expect("Should be recorded").token;
    assert_eq!(email_verification_count(&pool, &token).await?, 0);

    // Database - User record
    assert_eq!(user_count(&pool).await?, 1);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_returns_delivery_error_when_email_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(verification_config(Some(sender.clone()), true))
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error_message(&body), "Failed to send verification email");

    // Database - Email verification record
    let token = sender.sent().expect("Should be recorded").token;
    assert_eq!(email_verification_count(&pool, &token).await?, 0);

    Ok(())
}

// -------------------- Session Creation --------------------

#[tokio::test]
async fn sign_up_email_does_not_create_session_when_verification_required()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(verification_config(Some(sender), false))
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, headers, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["token"], Value::Null);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - Session records for the user
    assert_eq!(session_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_does_not_create_session_when_auto_sign_in_disabled()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.auto_sign_in = false;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, headers, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["token"], Value::Null);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - Session records for the user
    assert_eq!(session_count(&pool).await?, 0);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_creates_session_when_auto_sign_in_enabled()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, headers, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    // Cookies
    assert!(set_cookie(&headers).is_some());

    // Database - Session records for the user
    assert_eq!(session_count(&pool).await?, 1);

    Ok(())
}

#[tokio::test]
async fn sign_up_email_uses_remember_me_session_lifetime()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.session.expires_in = Duration::days(30);
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (status, _, response) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME,
            "rememberMe": true
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    let token = response["token"].as_str().unwrap();

    // Database - Session expiration
    let session = pool.find_session_by_token(token).await.unwrap().unwrap();
    assert!(session.expires_at > Utc::now() + Duration::days(29));

    Ok(())
}

#[tokio::test]
async fn sign_up_email_uses_default_session_lifetime() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.session.expires_in = Duration::days(30);
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let (omitted_status, _, omitted_response) = sign_up_email(
        &router,
        json!({
            "email": "omitted@example.com",
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;
    let (false_status, _, false_response) = sign_up_email(
        &router,
        json!({
            "email": "false@example.com",
            "password": TEST_PASSWORD,
            "name": TEST_NAME,
            "rememberMe": false
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(omitted_status, StatusCode::OK);
    assert_eq!(false_status, StatusCode::OK);

    // Database - Session expiration
    let omitted_token = omitted_response["token"].as_str().unwrap();
    let omitted_session = pool
        .find_session_by_token(omitted_token)
        .await
        .unwrap()
        .unwrap();
    assert!(omitted_session.expires_at > Utc::now() + Duration::hours(23));
    assert!(omitted_session.expires_at < Utc::now() + Duration::hours(25));

    let false_token = false_response["token"].as_str().unwrap();
    let false_session = pool
        .find_session_by_token(false_token)
        .await
        .unwrap()
        .unwrap();
    assert!(false_session.expires_at > Utc::now() + Duration::hours(23));
    assert!(false_session.expires_at < Utc::now() + Duration::hours(25));

    Ok(())
}

#[tokio::test]
async fn sign_up_email_returns_session_token_and_cookie() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, headers, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    let token = body["token"]
        .as_str()
        .expect("response should contain token");

    // Cookies
    let cookie = set_cookie(&headers).expect("session cookie should be set");
    assert!(cookie.contains("authr_session="));
    assert!(cookie.contains(token));
    assert!(cookie.to_ascii_lowercase().contains("httponly"));
    assert!(cookie.to_ascii_lowercase().contains("secure"));

    Ok(())
}

#[tokio::test]
async fn sign_up_email_records_request_metadata() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{SIGN_UP_EMAIL_PATH}"))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .insert_header(("user-agent", "Authr Test Agent"))
        .set_json(json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::OK);

    // Database - Session records for the user
    assert_eq!(session_count(&pool).await?, 1);

    // Database - Session request metadata
    let user = pool
        .find_user_by_email(TEST_EMAIL)
        .await?
        .expect("user should exist");
    let sessions = pool.find_sessions_by_user_id(&user.id.to_string()).await?;
    let session = sessions.first().expect("session should exist");

    // TestRequest does not provide a peer socket address.
    assert_eq!(session.ip_address, None);
    assert_eq!(session.user_agent.as_deref(), Some("Authr Test Agent"));

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn sign_up_email_propagates_database_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    pool.pool().close().await;

    // ----- Execute
    let (status, _, body) = sign_up_email(
        &router,
        json!({
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
            "name": TEST_NAME
        }),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error_message(&body), "Database operation failed");

    Ok(())
}
