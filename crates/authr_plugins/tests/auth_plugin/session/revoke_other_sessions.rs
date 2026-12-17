use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::session::REVOKE_OTHER_SESSIONS_PATH,
    },
    common::SqlxPool,
};
use chrono::Duration;
use serde_json::Value;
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

pub async fn request_revoke_other_sessions(
    router: &Router,
    token: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, REVOKE_OTHER_SESSIONS_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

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

// -------------------- Successful Revocation --------------------

#[tokio::test]
async fn revoke_other_sessions_deletes_other_user_sessions()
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
    let second = seed_session(store, &user).await;
    let third = seed_session(store, &user).await;

    // ----- Execute
    let (status, _, body) = request_revoke_other_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - Session records
    assert!(store.find_session_by_token(&second).await?.is_none());
    assert!(store.find_session_by_token(&third).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn revoke_other_sessions_preserves_current_session()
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
    seed_session(store, &user).await;

    // ----- Execute
    let (status, _, _) = request_revoke_other_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Session records
    let sessions = store.find_sessions_by_user_id(&user.id.to_string()).await?;
    assert_eq!(sessions.len(), 1);
    assert!(store.find_session_by_token(&token).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn revoke_other_sessions_does_not_clear_current_session_cookie()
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
    seed_session(store, &user).await;

    // ----- Execute
    let (status, headers, _) = request_revoke_other_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Cookies
    assert!(set_cookie(&headers).is_none());

    // Database - Current session record
    assert!(store.find_session_by_token(&token).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn revoke_other_sessions_does_not_delete_other_users_sessions()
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
    let (status, _, _) = request_revoke_other_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Other user's session record
    assert!(store.find_session_by_token(&other_token).await?.is_some());

    Ok(())
}

// -------------------- Authentication and Freshness --------------------

#[tokio::test]
async fn revoke_other_sessions_rejects_missing_authenticated_session()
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
    let second = seed_session(store, &user).await;

    // ----- Execute
    let (status, _, body) = request_revoke_other_sessions(&router, None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Unauthorized");

    // Database - Session records
    assert!(store.find_session_by_token(&token).await?.is_some());
    assert!(store.find_session_by_token(&second).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn revoke_other_sessions_rejects_stale_current_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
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
    let second = seed_session(store, &user).await;

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    // ----- Execute
    let (status, _, body) = request_revoke_other_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error_message(&body);

    // Database - Session records
    assert!(store.find_session_by_token(&token).await?.is_some());
    assert!(store.find_session_by_token(&second).await?.is_some());

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn revoke_other_sessions_propagates_database_errors()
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
    let second = seed_session(store, &user).await;

    execute_sql(store, BLOCK_SESSION_DELETION).await?;

    // ----- Execute
    let (status, _, body) = request_revoke_other_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_message(&body);

    // Database - Session records
    assert!(store.find_session_by_token(&token).await?.is_some());
    assert!(store.find_session_by_token(&second).await?.is_some());

    Ok(())
}
