use std::{error::Error, sync::Arc};

use authr_core::AuthrPool;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        handlers::user::{
            DELETE_USER_CALLBACK_PATH, DELETE_USER_PATH, VERIFICATION_PREFIX_DELETE_USER,
        },
        types::Account,
    },
    common::SqlxPool,
};
use chrono::Duration;
use serde_json::{Value, json};
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, TEST_PASSWORD,
        create_pool,
    },
    utils::{
        fixtures::{seed_credential_account, seed_session, seed_user},
        integrations::MockDeleteAccountVerificationSender,
        log::init_tracing,
        pool::execute_sql,
        requests::{assert_error_message, set_cookie},
    },
};

pub async fn delete_user(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{BASE_PATH}{DELETE_USER_PATH}"))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap();

    (status, headers, body)
}

/// Runs a raw SQL statement against the SQLite test database.
const BLOCK_USER_DELETION: &str = r#"CREATE TRIGGER block_user_deletion BEFORE DELETE ON "user" BEGIN SELECT RAISE(ABORT, 'deletion blocked'); END"#;

// -------------------- Feature and Request Validation --------------------

#[tokio::test]
async fn delete_user_rejects_disabled_feature() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) = delete_user(&router, None, json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Unauthorized");

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_rejects_invalid_request_origin() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{BASE_PATH}{DELETE_USER_PATH}"))
        .insert_header(("origin", "https://evil.example"))
        .insert_header(("cookie", format!("authr_session={token}")))
        .set_json(json!({}));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_rejects_disallowed_callback_url() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) = delete_user(
        &router,
        Some(&token),
        json!({"callbackURL": "https://evil.example/after"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

// -------------------- Password Verification --------------------

#[tokio::test]
async fn delete_user_verifies_supplied_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    seed_credential_account(pool, &user).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_rejects_incorrect_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    seed_credential_account(pool, &user).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": "wrong-password"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_rejects_password_without_credential_account()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_id(&user.id.to_string()).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_rejects_password_without_password_hash()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // Credential account without a password hash
    let mut account = Account::new_credential(user.id, String::new());
    account.password_hash = None;
    pool.create_account(account).await?;

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_id(&user.id.to_string()).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_rejects_password_exceeding_maximum_length()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.authentication.email_and_password.max_password_length = 16;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": "a".repeat(17)})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_returns_password_verification_error()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;
    seed_credential_account(pool, &user).await;

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_id(&user.id.to_string()).await?.is_some());

    Ok(())
}

// -------------------- Session Freshness --------------------

#[tokio::test]
async fn delete_user_requires_fresh_session_when_password_omitted()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.session.fresh_age = Duration::milliseconds(1);
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // Let the session age past the freshness window
    std::thread::sleep(std::time::Duration::from_millis(20));

    // ----- Execute
    let (status, _, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_allows_fresh_session_without_password()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_does_not_require_fresh_session_when_password_supplied()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.session.fresh_age = Duration::milliseconds(1);
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    seed_credential_account(pool, &user).await;
    let token = seed_session(pool, &user).await;

    // Let the session age past the freshness window
    std::thread::sleep(std::time::Duration::from_millis(20));

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_none());

    Ok(())
}

// -------------------- Verification Email --------------------

#[tokio::test]
async fn delete_user_creates_verification_when_sender_configured()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.delete_user.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, _) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Email
    let sent = sender.sent().expect("deletion email should be sent");
    assert_eq!(sent.user.email, TEST_EMAIL);

    // Database - Verification record
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", sent.token);
    assert!(
        pool.find_verification_by_identifier(&identifier)
            .await?
            .is_some()
    );

    Ok(())
}

#[tokio::test]
async fn delete_user_stores_correct_verification_value() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.delete_user.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();

    // ----- Execute
    let (status, _, _) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification record
    let sent = sender.sent().expect("deletion email should be sent");
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", sent.token);
    let verification = pool
        .find_verification_by_identifier(&identifier)
        .await?
        .expect("verification should be stored");

    assert_eq!(verification.value, user.id.to_string());

    Ok(())
}

#[tokio::test]
async fn delete_user_builds_callback_url() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.delete_user.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, _) = delete_user(
        &router,
        Some(&token),
        json!({"callbackURL": "https://app.example.com/after"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Email - Deletion URL
    let sent = sender.sent().expect("deletion email should be sent");
    let url = url::Url::parse(&sent.url)?;

    assert_eq!(
        url.path(),
        format!("{BASE_PATH}{DELETE_USER_CALLBACK_PATH}")
    );

    let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    assert!(query.contains(&("token".to_owned(), sent.token.clone())));
    assert!(query.contains(&(
        "callbackURL".to_owned(),
        "https://app.example.com/after".to_owned()
    )));

    Ok(())
}

#[tokio::test]
async fn delete_user_returns_verification_sent_response() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.delete_user.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, headers, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "Verification email sent");

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - User and session records
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());
    assert!(pool.find_session_by_token(&token).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_removes_verification_when_email_delivery_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::failing());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.delete_user.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, _) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // Database - Verification record
    let sent = sender
        .sent()
        .expect("sender should receive the attempted email");
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", sent.token);
    assert!(
        pool.find_verification_by_identifier(&identifier)
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn delete_user_returns_delivery_error_when_email_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::failing());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.delete_user.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, headers, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_error_message(&body);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

// -------------------- Immediate Deletion --------------------

#[tokio::test]
async fn delete_user_deletes_account_immediately() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(body.get("message").is_none());

    // Database - User, account and session records
    let user_id = user.id.to_string();
    assert!(pool.find_user_by_id(&user_id).await?.is_none());
    assert!(pool.find_accounts_by_user_id(&user_id).await?.is_empty());
    assert!(pool.find_session_by_token(&token).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_deletes_account_immediately_when_no_sender()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, _, _) = delete_user(
        &router,
        Some(&token),
        json!({"callbackURL": "https://app.example.com/after"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_clears_session_cookie_after_immediate_deletion()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    // ----- Execute
    let (status, headers, _) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Cookies
    let cookie = set_cookie(&headers).expect("session cookie should be cleared");
    assert!(cookie.contains("authr_session="));
    assert!(cookie.to_ascii_lowercase().contains("max-age=0"));

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn delete_user_propagates_account_lookup_errors() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    execute_sql(pool, r#"DROP TABLE "account""#).await?;

    // ----- Execute
    let (status, _, body) =
        delete_user(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    Ok(())
}

#[tokio::test]
async fn delete_user_propagates_verification_storage_errors()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
            config.security.delete_user.sender = Some(sender.clone());
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    execute_sql(pool, r#"DROP TABLE "verification""#).await?;

    // ----- Execute
    let (status, _, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Email
    assert!(sender.sent().is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_propagates_user_deletion_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let user = seed_user(pool, TEST_EMAIL).await;
    let token = seed_session(pool, &user).await;

    execute_sql(pool, BLOCK_USER_DELETION).await?;

    // ----- Execute
    let (status, headers, body) = delete_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - User record
    assert!(pool.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}
