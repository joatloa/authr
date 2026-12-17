use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        cookies::SESSION_COOKIE_NAME, database::operations::AuthDatabaseOperations,
        handlers::session::LIST_SESSIONS_PATH, types::Session,
    },
    common::SqlxPool,
};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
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
        log::init_tracing,
        store::execute_sql,
    },
};

pub async fn request_list_sessions(router: &Router, token: Option<&str>) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::get()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, LIST_SESSIONS_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("{SESSION_COOKIE_NAME}={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap_or(Value::Null);

    (status, body)
}

// -------------------- Successful Cases --------------------

#[tokio::test]
async fn list_sessions_returns_active_user_sessions() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let first_token = seed_session(store, &user).await;
    let second_token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_list_sessions(&router, Some(&first_token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sessions"].as_array().unwrap().len(), 2);

    let session_tokens = [first_token.as_str(), second_token.as_str()];

    let sessions = body["sessions"].as_array().unwrap();

    for session_token in session_tokens {
        let session = store.find_session_by_token(session_token).await?.unwrap();

        assert!(
            sessions
                .iter()
                .any(|item| item["id"] == session.id.to_string())
        );
    }

    Ok(())
}

#[tokio::test]
async fn list_sessions_excludes_expired_sessions() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    let expired_session = Session::new(user.id, None, None);
    let expired_token = expired_session.token.clone();

    let expired_session = store
        .create_session(expired_session, Duration::seconds(-1))
        .await?;

    // ----- Execute
    let (status, body) = request_list_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sessions"].as_array().unwrap().len(), 1);
    assert!(
        body["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|session| session["id"] != expired_session.id.to_string())
    );

    // Database - Expired session
    assert!(store.find_session_by_token(&expired_token).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn list_sessions_returns_session_metadata() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    let session = Session::new(
        user.id,
        Some("192.0.2.10".to_owned()),
        Some("Authr test client".to_owned()),
    );

    let session = store.create_session(session, Duration::days(1)).await?;

    // ----- Execute
    let (status, body) = request_list_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    let response_session = body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == session.id.to_string())
        .unwrap();

    assert_eq!(response_session["ipAddress"], "192.0.2.10");
    assert_eq!(response_session["userAgent"], "Authr test client");

    let created_at: DateTime<Utc> = serde_json::from_value(response_session["createdAt"].clone())?;

    let expires_at: DateTime<Utc> = serde_json::from_value(response_session["expiresAt"].clone())?;

    assert_eq!(created_at, session.created_at);
    assert_eq!(expires_at, session.expires_at);

    Ok(())
}

#[tokio::test]
async fn list_sessions_does_not_expose_session_tokens() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    let second_token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_list_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    let response = body.to_string();

    assert!(!response.contains(&token));
    assert!(!response.contains(&second_token));

    Ok(())
}

// -------------------- Authentication and Freshness --------------------

#[tokio::test]
async fn list_sessions_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_list_sessions(&router, None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn list_sessions_rejects_missing_current_session() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_list_sessions(&router, Some("unknown-session-token")).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn list_sessions_rejects_expired_current_session() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = crate::utils::fixtures::seed_user(store, TEST_EMAIL).await;
    let session = Session::new(user.id, None, None);
    let token = session.token.clone();

    store.create_session(session, Duration::seconds(-1)).await?;

    // ----- Execute
    let (status, _) = request_list_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Database - Expired session
    assert!(store.find_session_by_token(&token).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn list_sessions_rejects_stale_current_session() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.session.fresh_age = Duration::milliseconds(1);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    // ----- Execute
    let (status, _) = request_list_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

// -------------------- User Isolation --------------------

#[tokio::test]
async fn list_sessions_does_not_return_another_users_sessions()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    let other_user = seed_user(store, "other@example.com").await;
    let other_token = seed_session(store, &other_user).await;

    // ----- Execute
    let (status, body) = request_list_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sessions"].as_array().unwrap().len(), 1);

    // Database - Other user's session
    assert!(store.find_session_by_token(&other_token).await?.is_some());

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn list_sessions_propagates_database_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    execute_sql(store, r#"DROP TABLE "session""#).await?;

    // ----- Execute
    let (status, _) = request_list_sessions(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}
