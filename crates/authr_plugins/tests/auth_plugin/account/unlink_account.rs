use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::account::UNLINK_ACCOUNT_PATH,
        types::Account,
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
        operations::sign_up,
    },
    utils::{
        fixtures::{seed_session, seed_social_account, seed_user},
        log::init_tracing,
    },
};

async fn request_unlink_account(router: &Router, token: &str, body: Value) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, UNLINK_ACCOUNT_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .insert_header(("cookie", format!("authr_session={token}")))
        .set_json(body);

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}

// -------------------- Account Removal --------------------

#[tokio::test]
async fn unlink_account_deletes_owned_account() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_unlink_account(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - Account record
    assert!(store.find_account_by_id(&account_id).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn unlink_account_returns_success_when_deleted() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;
    let account = seed_social_account(store, &user, "test", "provider-user").await;

    // This will be the last account after deletion
    seed_social_account(store, &user, "test", "another-provider-user").await;

    // ----- Execute
    let (status, body) =
        request_unlink_account(&router, &token, json!({"accountId": account.id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    Ok(())
}

#[tokio::test]
async fn unlink_account_rejects_unknown_account() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, _) =
        request_unlink_account(&router, &token, json!({"accountId": "unknown-account"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn unlink_account_rejects_account_owned_by_another_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let other_user = seed_user(store, "other@example.com").await;
    let other_account = seed_social_account(store, &other_user, "test", "provider-user").await;

    // ----- Execute
    let (status, _) =
        request_unlink_account(&router, &token, json!({"accountId": other_account.id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Database - Account record
    assert!(
        store.find_account_by_id(&other_account.id.to_string())
            .await?
            .is_some()
    );

    Ok(())
}

// -------------------- Last Account Protection --------------------

#[tokio::test]
async fn unlink_account_rejects_unlinking_last_account_by_default()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store
        .find_user_by_email(crate::common::TEST_EMAIL)
        .await?
        .unwrap();
    let account = store
        .find_accounts_by_user_id(&user.id.to_string())
        .await?
        .pop()
        .unwrap();

    // ----- Execute
    let (status, _) = request_unlink_account(
        &router,
        &token,
        json!({"accountId": account.id.to_string()}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Database - Account record
    assert!(
        store.find_account_by_id(&account.id.to_string())
            .await?
            .is_some()
    );

    Ok(())
}

#[tokio::test]
async fn unlink_account_allows_unlinking_last_account_when_configured()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.account.allow_unlinking_all = true;
        })
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store
        .find_user_by_email(crate::common::TEST_EMAIL)
        .await?
        .unwrap();
    let account = store
        .find_accounts_by_user_id(&user.id.to_string())
        .await?
        .pop()
        .unwrap();
    let account_id = account.id.to_string();

    // ----- Execute
    let (status, body) =
        request_unlink_account(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - Account record
    assert!(
        store.find_account_by_id(&account.id.to_string())
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn unlink_account_allows_unlinking_when_multiple_accounts_exist()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store
        .find_user_by_email(crate::common::TEST_EMAIL)
        .await?
        .unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;
    assert_eq!(
        store.find_accounts_by_user_id(&user.id.to_string())
            .await?
            .len(),
        2
    );

    // ----- Execute
    let (status, body) =
        request_unlink_account(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);

    // Database - Account record
    assert_eq!(
        store.find_accounts_by_user_id(&user.id.to_string())
            .await?
            .len(),
        1
    );

    Ok(())
}
