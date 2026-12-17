use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::session::GET_SESSION_PATH,
        types::Session,
    },
    common::SqlxPool,
};
use chrono::Duration;
use serde_json::Value;
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, create_pool,
    },
    utils::{fixtures::seed_user, log::init_tracing},
};

async fn request_get_session(router: &Router, token: Option<&str>) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::get()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, GET_SESSION_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}

// -------------------- Missing and Invalid Sessions --------------------

#[tokio::test]
async fn get_session_returns_null_without_session_cookie()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, body) = request_get_session(&router, None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_null());

    Ok(())
}

#[tokio::test]
async fn get_session_returns_null_for_unknown_session() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, body) = request_get_session(&router, Some("unknown-session-token")).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_null());

    Ok(())
}

#[tokio::test]
async fn get_session_returns_null_for_expired_session() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let session = Session::new(user.id, None, None);
    let token = session.token.clone();
    store.create_session(session, Duration::seconds(-1)).await?;

    // ----- Execute
    let (status, body) = request_get_session(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_null());

    // Database - Session record
    assert!(store.find_session_by_token(&token).await?.is_none());

    Ok(())
}
