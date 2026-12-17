use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        cookies::SESSION_COOKIE_NAME, database::operations::AuthDatabaseOperations,
        handlers::password::VERIFY_PASSWORD_PATH,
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
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, TEST_PASSWORD,
        create_pool,
    },
    utils::{
        fixtures::{seed_credential_account, seed_session, seed_user},
        log::init_tracing,
        store::execute_sql,
    },
};

// -------------------- Request Helpers --------------------

async fn request_verify_password(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, VERIFY_PASSWORD_PATH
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

// -------------------- Successful Verification --------------------

#[tokio::test]
async fn verify_password_accepts_correct_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) =
        request_verify_password(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    Ok(())
}

// -------------------- Configuration Validation --------------------

#[tokio::test]
async fn verify_password_rejects_disabled_email_password_auth()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_and_password.enabled = false;
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_verify_password(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

// -------------------- Session and Account Validation --------------------

#[tokio::test]
async fn verify_password_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;

    // ----- Execute
    let (status, _) =
        request_verify_password(&router, None, json!({"password": TEST_PASSWORD})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn verify_password_rejects_missing_credential_account()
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

    // ----- Execute
    let (status, _) =
        request_verify_password(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn verify_password_rejects_missing_password_hash() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let mut account = seed_credential_account(store, &user).await;
    let token = seed_session(store, &user).await;

    account.password_hash = None;
    store.update_account(account).await?;

    // ----- Execute
    let (status, _) =
        request_verify_password(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

// -------------------- Password Validation --------------------

#[tokio::test]
async fn verify_password_rejects_incorrect_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) = request_verify_password(
        &router,
        Some(&token),
        json!({"password": "incorrect-password"}),
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn verify_password_returns_verification_operation_error()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let mut account = seed_credential_account(store, &user).await;
    let token = seed_session(store, &user).await;

    account.password_hash = Some("not-a-valid-argon2-hash".to_owned());
    store.update_account(account).await?;

    // ----- Execute
    let (status, _) =
        request_verify_password(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn verify_password_propagates_database_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    seed_credential_account(store, &user).await;
    let token = seed_session(store, &user).await;

    execute_sql(store, r#"DROP TABLE "account""#).await?;

    // ----- Execute
    let (status, _) =
        request_verify_password(&router, Some(&token), json!({"password": TEST_PASSWORD})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}
