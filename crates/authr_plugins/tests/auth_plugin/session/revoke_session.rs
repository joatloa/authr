use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{database::operations::AuthDatabaseOperations, handlers::session::REVOKE_SESSION_PATH},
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
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, create_pool,
        operations::sign_up,
    },
    utils::{
        fixtures::{seed_session, seed_user},
        log::init_tracing,
        store::execute_sql,
        requests::{assert_error_message, set_cookie},
    },
};

pub async fn request_revoke_session(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, REVOKE_SESSION_PATH
        ))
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

const BLOCK_SESSION_DELETION: &str = r#"CREATE TRIGGER block_session_deletion BEFORE DELETE ON "session" BEGIN SELECT RAISE(ABORT, 'deletion blocked'); END"#;

/// Waits long enough for the session to leave the freshness window.
fn wait_for_session_to_go_stale() {
    std::thread::sleep(std::time::Duration::from_millis(20));
}

// -------------------- Successful Revocation --------------------

#[tokio::test]
async fn revoke_session_deletes_owned_target_session() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let target = seed_session(store, &user).await;

    // ----- Execute
    let (status, _, body) =
        request_revoke_session(&router, Some(&token), json!({"token": target})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - Session records
    assert!(store.find_session_by_token(&target).await?.is_none());
    assert!(store.find_session_by_token(&token).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn revoke_session_can_revoke_current_session() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, _, body) =
        request_revoke_session(&router, Some(&token), json!({"token": token})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - Session record
    assert!(store.find_session_by_token(&token).await?.is_none());

    Ok(())
}

// -------------------- Session Cookie --------------------

#[tokio::test]
async fn revoke_session_clears_cookie_when_current_session_revoked()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    let token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, headers, _) =
        request_revoke_session(&router, Some(&token), json!({"token": token})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Cookies
    let cookie = set_cookie(&headers).expect("session cookie should be cleared");
    assert!(cookie.contains("authr_session="));
    assert!(cookie.to_ascii_lowercase().contains("max-age=0"));

    Ok(())
}

#[tokio::test]
async fn revoke_session_does_not_clear_cookie_when_other_session_revoked()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let target = seed_session(store, &user).await;

    // ----- Execute
    let (status, headers, _) =
        request_revoke_session(&router, Some(&token), json!({"token": target})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    Ok(())
}

// -------------------- Target Validation --------------------

#[tokio::test]
async fn revoke_session_returns_false_for_unknown_target()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, headers, body) = request_revoke_session(
        &router,
        Some(&token),
        json!({"token": "unknown-session-token"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], false);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - Current session record
    assert!(store.find_session_by_token(&token).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn revoke_session_returns_false_for_other_users_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();
    let other_user = seed_user(store, "other@example.com").await;
    let other_token = seed_session(store, &other_user).await;

    // ----- Execute
    let (status, _, body) =
        request_revoke_session(&router, Some(&token), json!({"token": other_token})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], false);

    // Database - Other user's session record
    assert!(store.find_session_by_token(&other_token).await?.is_some());

    Ok(())
}

// -------------------- Authentication and Freshness --------------------

#[tokio::test]
async fn revoke_session_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, _, body) = request_revoke_session(&router, None, json!({"token": token})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Unauthorized");

    // Database - Session record
    assert!(store.find_session_by_token(&token).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn revoke_session_rejects_stale_current_session() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.session.fresh_age = Duration::milliseconds(1);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let target = seed_session(store, &user).await;

    wait_for_session_to_go_stale();

    // ----- Execute
    let (status, _, body) =
        request_revoke_session(&router, Some(&token), json!({"token": target})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    // Database - Target session record
    assert!(store.find_session_by_token(&target).await?.is_some());

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn revoke_session_propagates_delete_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let target = seed_session(store, &user).await;

    execute_sql(store, BLOCK_SESSION_DELETION).await?;

    // ----- Execute
    let (status, headers, body) =
        request_revoke_session(&router, Some(&token), json!({"token": target})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - Target session record
    assert!(store.find_session_by_token(&target).await?.is_some());

    Ok(())
}
