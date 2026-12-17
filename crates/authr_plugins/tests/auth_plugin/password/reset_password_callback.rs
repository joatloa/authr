use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        handlers::password::RESET_PASSWORD_CALLBACK_PATH, types::Verification,
    },
    common::SqlxPool,
};
use chrono::{Duration, Utc};
use serde_json::Value;
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, ENCODED_CALLBACK_URL, FRONTEND_ORIGIN,
        TEST_EMAIL, create_pool,
    },
    utils::{fixtures::seed_user, log::init_tracing},
};

// -------------------- Request Helpers --------------------

pub async fn request_reset_password_callback(
    router: &Router,
    token: &str,
    query: &str,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let request = TestRequest::get()
        .uri(format!(
            "{}{}{}?{query}",
            BACKEND_ORIGIN,
            BASE_PATH,
            RESET_PASSWORD_CALLBACK_PATH.replace("{token}", token)
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    // Redirect responses have no JSON body
    let body = read_body_json(response).await.unwrap_or(Value::Null);

    (status, headers, body)
}

// -------------------- Successful Cases --------------------

#[tokio::test]
async fn reset_password_callback_redirects_with_valid_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;
    store
        .create_verification(Verification::new(
            "reset-password:valid-token".to_owned(),
            user.id.to_string(),
            Utc::now() + Duration::minutes(5),
        ))
        .await?;

    // ----- Execute
    let (status, headers, _) = request_reset_password_callback(
        &router,
        "valid-token",
        &format!("callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FOUND);
    let location = headers.get("location").unwrap().to_str()?;
    assert!(location.contains("token=valid-token"));

    Ok(())
}

#[tokio::test]
async fn reset_password_callback_redirects_with_invalid_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, headers, _) = request_reset_password_callback(
        &router,
        "missing-token",
        &format!("callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FOUND);
    let location = headers.get("location").unwrap().to_str()?;
    assert!(location.contains("error=INVALID_TOKEN"));

    Ok(())
}

#[tokio::test]
async fn reset_password_callback_redirects_with_expired_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    store
        .create_verification(Verification::new(
            "reset-password:expired-token".to_owned(),
            "user-id".to_owned(),
            Utc::now() - Duration::seconds(1),
        ))
        .await?;

    // ----- Execute
    let (status, headers, _) = request_reset_password_callback(
        &router,
        "expired-token",
        &format!("callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FOUND);
    let location = headers.get("location").unwrap().to_str()?;
    assert!(location.contains("error=INVALID_TOKEN"));

    Ok(())
}

// -------------------- Callback URL Validation --------------------

#[tokio::test]
async fn reset_password_callback_rejects_disallowed_callback_url()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, _) = request_reset_password_callback(
        &router,
        "token",
        "callbackURL=https%3A%2F%2Fevil.example%2F",
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn reset_password_callback_rejects_invalid_resolved_callback_url()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, _) =
        request_reset_password_callback(&router, "token", "callbackURL=%25%25%25").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}
