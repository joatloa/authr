use std::{error::Error, sync::Arc};

use authr_core::{AuthrStore, crypto::create_argon2};
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::password::CHANGE_PASSWORD_PATH,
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
        create_pool, operations::sign_up,
    },
    utils::{
        fixtures::{seed_session, seed_user},
        log::init_tracing,
        store::execute_sql,
    },
};

pub async fn request_change_password(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, CHANGE_PASSWORD_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}

fn change_body(current: &str, new: &str, revoke: Option<bool>) -> Value {
    let mut body = json!({"currentPassword": current, "newPassword": new});

    if let Some(revoke) = revoke {
        body["revokeOtherSessions"] = json!(revoke);
    }

    body
}

// -------------------- Successful Password Changes --------------------

#[tokio::test]
async fn change_password_updates_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    let token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, body) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], true);

    // Password - New password can be used
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body("new-password-123", "another-password-123", None),
    )
    .await;

    assert_eq!(status, StatusCode::OK);

    Ok(())
}

#[tokio::test]
async fn change_password_stores_hashed_new_password() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Password hash
    let account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();
    let hash = account.password_hash.unwrap();

    assert_ne!(hash, "new-password-123");
    assert!(
        authr_core::crypto::verify_password(
            Arc::new(create_argon2()),
            "new-password-123".to_owned(),
            hash
        )
        .await?
    );

    Ok(())
}

#[tokio::test]
async fn change_password_does_not_revoke_sessions_by_default()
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
    let other = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Sessions
    assert!(store.find_session_by_token(&token).await?.is_some());
    assert!(store.find_session_by_token(&other).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn change_password_revokes_other_sessions_when_requested()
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
    let other = seed_session(store, &user).await;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", Some(true)),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Sessions
    assert!(store.find_session_by_token(&token).await?.is_some());
    assert!(store.find_session_by_token(&other).await?.is_none());

    Ok(())
}

// -------------------- Feature and Request Validation --------------------

#[tokio::test]
async fn change_password_rejects_disabled_email_password_auth()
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
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn change_password_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        None,
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn change_password_rejects_invalid_new_password() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    let token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "short", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn change_password_rejects_missing_credential_account()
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

    let account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();

    store.delete_account_by_id(&account.id.to_string()).await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn change_password_rejects_missing_existing_password_hash()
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

    let mut account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();

    account.password_hash = None;
    store.update_account(account).await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn change_password_rejects_incorrect_current_password()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    let token = sign_up(&router).await?.token.unwrap();

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body("wrong-password", "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn change_password_returns_verification_operation_error()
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

    let mut account = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .unwrap();

    account.password_hash = Some("not-a-valid-argon2-hash".to_owned());
    store.update_account(account).await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

// -------------------- Database Errors --------------------

#[tokio::test]
async fn change_password_returns_error_when_account_update_returns_none()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();

    execute_sql(
        store,
        r#"CREATE TRIGGER remove_account_before_update BEFORE UPDATE ON "account" BEGIN DELETE FROM "account" WHERE id = OLD.id; SELECT RAISE(IGNORE); END"#,
    )
    .await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn change_password_propagates_account_update_database_errors()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();

    execute_sql(
        store,
        r#"CREATE TRIGGER block_account_update BEFORE UPDATE ON "account" BEGIN SELECT RAISE(ABORT, 'blocked'); END"#,
    )
    .await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn change_password_propagates_session_deletion_database_errors()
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

    execute_sql(
        store,
        r#"CREATE TRIGGER block_session_deletion BEFORE DELETE ON "session" BEGIN SELECT RAISE(ABORT, 'blocked'); END"#,
    )
    .await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", Some(true)),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn change_password_propagates_database_lookup_errors()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let token = sign_up(&router).await?.token.unwrap();

    execute_sql(store, r#"DROP TABLE "account""#).await?;

    // ----- Execute
    let (status, _) = request_change_password(
        &router,
        Some(&token),
        change_body(TEST_PASSWORD, "new-password-123", None),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}
