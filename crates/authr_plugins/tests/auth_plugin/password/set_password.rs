use std::{error::Error, sync::Arc};

use authr_core::{
    AuthrStore,
    crypto::{create_argon2, verify_password},
};
use authr_plugins::{
    auth::{
        cookies::SESSION_COOKIE_NAME, database::operations::AuthDatabaseOperations,
        handlers::password::SET_PASSWORD_PATH, types::Account,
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
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, create_pool,
    },
    utils::{
        fixtures::{seed_credential_account, seed_session, seed_user},
        log::init_tracing,
        store::execute_sql,
    },
};

async fn request_set_password(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, SET_PASSWORD_PATH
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

// -------------------- Successful Password Setting --------------------

#[tokio::test]
async fn set_password_creates_credential_account() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    let (status, body) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Database - Account
    let account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();
    assert!(account.password_hash.is_some());

    Ok(())
}

#[tokio::test]
async fn set_password_updates_existing_account_without_password()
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
    let account = Account::new_social(
        user.id,
        "credential".to_owned(),
        user.id.to_string(),
        Some("access".to_owned()),
        Some("refresh".to_owned()),
        None,
        None,
        Some("scope".to_owned()),
        Some("id-token".to_owned()),
    );
    store.create_account(account).await?;

    // ----- Execute
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Account
    let account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();
    assert!(account.password_hash.is_some());
    assert_eq!(account.access_token.as_deref(), Some("access"));

    Ok(())
}

#[tokio::test]
async fn set_password_stores_hashed_password() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Password
    let account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();
    let hash = account.password_hash.unwrap();

    assert_ne!(hash, "new-password-123");
    assert!(
        verify_password(
            Arc::new(create_argon2()),
            "new-password-123".to_owned(),
            hash
        )
        .await?
    );

    Ok(())
}

// -------------------- Configuration Validation --------------------

#[tokio::test]
async fn set_password_rejects_disabled_email_password_auth()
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
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

// -------------------- Session and Password Validation --------------------

#[tokio::test]
async fn set_password_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) =
        request_set_password(&router, None, json!({"newPassword": "new-password-123"})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn set_password_rejects_invalid_new_password() -> Result<(), Box<dyn Error + Send + Sync>> {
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
        request_set_password(&router, Some(&token), json!({"newPassword": "short"})).await;

    // ----- Verify
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn set_password_rejects_when_password_already_set() -> Result<(), Box<dyn Error + Send + Sync>>
{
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
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::CONFLICT);

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn set_password_returns_error_when_account_update_returns_none()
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
    let account = Account::new_social(
        user.id,
        "credential".to_owned(),
        user.id.to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    store.create_account(account).await?;
    execute_sql(
        store,
        r#"
            CREATE TRIGGER remove_account_before_update
            BEFORE UPDATE ON "account"
            BEGIN
                DELETE FROM "account" WHERE id = OLD.id;
                SELECT RAISE(IGNORE);
            END
        "#,
    )
    .await?;

    // ----- Execute
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn set_password_propagates_account_lookup_database_errors()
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
    execute_sql(store, r#"DROP TABLE "account""#).await?;

    // ----- Execute
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn set_password_propagates_account_creation_database_errors()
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
    execute_sql(
        store,
        r#"
            CREATE TRIGGER block_account_creation
            BEFORE INSERT ON "account"
            BEGIN
                SELECT RAISE(ABORT, 'blocked');
            END
        "#,
    )
    .await?;

    // ----- Execute
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn set_password_propagates_account_update_database_errors()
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
    let account = Account::new_social(
        user.id,
        "credential".to_owned(),
        user.id.to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    store.create_account(account).await?;
    execute_sql(
        store,
        r#"
            CREATE TRIGGER block_account_update
            BEFORE UPDATE ON "account"
            BEGIN
                SELECT RAISE(ABORT, 'blocked');
            END
        "#,
    )
    .await?;

    // ----- Execute
    let (status, _) = request_set_password(
        &router,
        Some(&token),
        json!({"newPassword": "new-password-123"}),
    )
    .await;

    // ----- Verify
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}
