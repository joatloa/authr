use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::account::LIST_ACCOUNTS_PATH,
        types::Account,
    },
    common::SqlxPool,
};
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
        fixtures::{seed_session, seed_social_account, seed_user},
        log::init_tracing,
    },
};

async fn request_list_accounts(router: &Router, token: Option<&str>) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::get()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, LIST_ACCOUNTS_PATH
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

// -------------------- Successful Account Listing --------------------

#[tokio::test]
async fn list_accounts_returns_accounts_for_authenticated_user()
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
    seed_social_account(store, &user, "test", "provider-user").await;

    // ----- Execute
    let (status, body) = request_list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    let accounts = body["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 1);

    // Database - Account records
    let accounts = store.find_accounts_by_user_id(&user.id.to_string()).await?;
    assert_eq!(accounts.len(), 1);

    Ok(())
}

#[tokio::test]
async fn list_accounts_maps_account_fields() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    let account_id = account.id.to_string();
    let user_id = account.user_id.to_string();

    // ----- Execute
    let (status, body) = request_list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    let accounts = body["accounts"].as_array().unwrap();

    let account = accounts
        .iter()
        .find(|account| account["id"] == account_id)
        .unwrap();

    assert_eq!(account["providerId"], "test");
    assert_eq!(account["accountId"], "provider-user");
    assert_eq!(account["userId"], user_id);
    assert!(account["createdAt"].as_str().is_some());
    assert!(account["updatedAt"].as_str().is_some());

    Ok(())
}

#[tokio::test]
async fn list_accounts_parses_scopes() -> Result<(), Box<dyn Error + Send + Sync>> {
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
        "test".to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        Some("openid email profile".to_owned()),
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) = request_list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    let accounts = body["accounts"].as_array().unwrap();

    let account = accounts
        .iter()
        .find(|account| account["id"] == account_id)
        .unwrap();

    assert_eq!(
        account["scopes"],
        serde_json::json!(["openid", "email", "profile"])
    );

    Ok(())
}

#[tokio::test]
async fn list_accounts_returns_null_scopes_when_absent() -> Result<(), Box<dyn Error + Send + Sync>>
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
    let (status, body) = request_list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    let accounts = body["accounts"].as_array().unwrap();

    let account = accounts
        .iter()
        .find(|account| account["id"] == account_id)
        .unwrap();

    assert!(account["scopes"].is_null());

    Ok(())
}

#[tokio::test]
async fn list_accounts_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_list_accounts(&router, None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}
