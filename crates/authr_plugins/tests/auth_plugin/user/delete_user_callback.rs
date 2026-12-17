use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        cookies::SESSION_COOKIE_NAME,
        database::operations::AuthDatabaseOperations,
        handlers::user::{DELETE_USER_CALLBACK_PATH, VERIFICATION_PREFIX_DELETE_USER},
    },
    common::SqlxPool,
};
use chrono::Duration;
use reqwest::header;
use serde_json::{Value, json};
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, CALLBACK_URL, ENCODED_CALLBACK_URL,
        FRONTEND_ORIGIN, TEST_EMAIL, create_pool, operations::sign_up,
    },
    utils::{
        fixtures::{seed_credential_account, seed_delete_user_verification, seed_user},
        log::init_tracing,
        store::execute_sql,
        requests::{assert_error_message, set_cookie},
    },
};

pub async fn request_delete_user_callback(
    router: &Router,
    token: Option<&str>,
    query: &str,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::get()
        .uri(format!(
            "{}{}{}?{query}",
            BACKEND_ORIGIN, BASE_PATH, DELETE_USER_CALLBACK_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

    if let Some(token) = token {
        request = request.insert_header((header::COOKIE, format!("{SESSION_COOKIE_NAME}={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    // Redirect responses have no JSON body
    let body = read_body_json(response).await.unwrap_or(Value::Null);

    (status, headers, body)
}

const BLOCK_USER_DELETION: &str = r#"CREATE TRIGGER block_user_deletion BEFORE DELETE ON "user" BEGIN SELECT RAISE(ABORT, 'deletion blocked'); END"#;

/// Signs up the test user and stores a valid deletion verification for them.
async fn sign_up_with_verification(
    router: &Router,
    verification_token: &str,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up(router).await?.token.unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();

    seed_delete_user_verification(
        store,
        verification_token,
        &user.id.to_string(),
        Duration::minutes(10),
    )
    .await?;

    Ok(session_token)
}

// -------------------- Successful Deletion --------------------

#[tokio::test]
async fn delete_user_callback_deletes_user_with_valid_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up_with_verification(&router, "valid-token").await?;
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();

    // ----- Execute
    let (status, _, _) =
        request_delete_user_callback(&router, Some(&session_token), "token=valid-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - User, account and session records
    let user_id = user.id.to_string();
    assert!(store.find_user_by_id(&user_id).await?.is_none());
    assert!(store.find_accounts_by_user_id(&user_id).await?.is_empty());
    assert!(store.find_session_by_token(&session_token).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_consumes_verification() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up_with_verification(&router, "valid-token").await?;

    // ----- Execute
    let (status, _, _) =
        request_delete_user_callback(&router, Some(&session_token), "token=valid-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification record
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}valid-token");
    assert!(
        store.find_verification_by_identifier(&identifier)
            .await?
            .is_none()
    );

    Ok(())
}

// -------------------- Feature and Request Validation --------------------

#[tokio::test]
async fn delete_user_callback_rejects_disabled_feature() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, _, body) =
        request_delete_user_callback(&router, Some(&session_token), "token=valid-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    // Database - User record
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    sign_up_with_verification(&router, "valid-token").await?;

    // ----- Execute
    let (status, _, _) = request_delete_user_callback(&router, None, "token=valid-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Database - User and verification records
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());
    assert!(
        store.find_verification_by_identifier(&format!(
            "{VERIFICATION_PREFIX_DELETE_USER}valid-token"
        ))
        .await?
        .is_some()
    );

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_rejects_disallowed_callback_url()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up_with_verification(&router, "valid-token").await?;

    // ----- Execute
    let (status, _, body) = request_delete_user_callback(
        &router,
        Some(&session_token),
        "token=valid-token&callbackURL=https%3A%2F%2Fevil.example%2Fafter",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    // Database - User and verification records
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());
    assert!(
        store.find_verification_by_identifier(&format!(
            "{VERIFICATION_PREFIX_DELETE_USER}valid-token"
        ))
        .await?
        .is_some()
    );

    Ok(())
}

// -------------------- Verification Token Validation --------------------

#[tokio::test]
async fn delete_user_callback_rejects_unknown_token() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, _, body) =
        request_delete_user_callback(&router, Some(&session_token), "token=unknown-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    // Database - User record
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_rejects_expired_token() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up(&router).await?.token.unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();

    seed_delete_user_verification(
        store,
        "expired-token",
        &user.id.to_string(),
        Duration::seconds(-1),
    )
    .await?;

    // ----- Execute
    let (status, _, body) =
        request_delete_user_callback(&router, Some(&session_token), "token=expired-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    // Database - User record
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_rejects_token_for_another_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up(&router).await?.token.unwrap();
    let other_user = seed_user(store, "other@example.com").await;
    seed_credential_account(store, &other_user).await;

    seed_delete_user_verification(
        store,
        "other-user-token",
        &other_user.id.to_string(),
        Duration::minutes(10),
    )
    .await?;

    // ----- Execute
    let (status, _, body) =
        request_delete_user_callback(&router, Some(&session_token), "token=other-user-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error_message(&body);

    // Database - Both users remain
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());
    assert!(
        store.find_user_by_email("other@example.com")
            .await?
            .is_some()
    );

    Ok(())
}

// -------------------- Response --------------------

#[tokio::test]
async fn delete_user_callback_redirects_after_deletion() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up_with_verification(&router, "valid-token").await?;

    // ----- Execute
    let (status, headers, _) = request_delete_user_callback(
        &router,
        Some(&session_token),
        &format!("token=valid-token&callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        headers
            .get("location")
            .and_then(|value| value.to_str().ok()),
        Some(CALLBACK_URL)
    );

    // Database - User record
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_clears_session_cookie_after_redirect()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;

    let session_token = sign_up_with_verification(&router, "valid-token").await?;

    // ----- Execute
    let (status, headers, _) = request_delete_user_callback(
        &router,
        Some(&session_token),
        &format!("token=valid-token&callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FOUND);

    // Cookies
    let cookie = set_cookie(&headers).expect("session cookie should be cleared");
    assert!(cookie.contains("authr_session="));
    assert!(cookie.to_ascii_lowercase().contains("max-age=0"));

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_returns_json_without_callback_url()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;

    let session_token = sign_up_with_verification(&router, "valid-token").await?;

    // ----- Execute
    let (status, headers, body) =
        request_delete_user_callback(&router, Some(&session_token), "token=valid-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"success": true}));
    assert!(headers.get("location").is_none());

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_clears_session_cookie_without_redirect()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;

    let session_token = sign_up_with_verification(&router, "valid-token").await?;

    // ----- Execute
    let (status, headers, _) =
        request_delete_user_callback(&router, Some(&session_token), "token=valid-token").await;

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
async fn delete_user_callback_propagates_verification_consumption_errors()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up(&router).await?.token.unwrap();

    execute_sql(store, r#"DROP TABLE "verification""#).await?;

    // ----- Execute
    let (status, _, body) =
        request_delete_user_callback(&router, Some(&session_token), "token=valid-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Database - User record
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn delete_user_callback_propagates_user_deletion_errors()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.delete_user.enabled = true;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let session_token = sign_up_with_verification(&router, "valid-token").await?;

    execute_sql(store, BLOCK_USER_DELETION).await?;

    // ----- Execute
    let (status, headers, body) =
        request_delete_user_callback(&router, Some(&session_token), "token=valid-token").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - User record
    assert!(store.find_user_by_email(TEST_EMAIL).await?.is_some());

    Ok(())
}
