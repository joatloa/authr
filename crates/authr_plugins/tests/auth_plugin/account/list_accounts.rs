use std::error::Error;

use authr_core::AuthrPool;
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
        operations::sign_up,
    },
    utils::log::init_tracing,
};

async fn list_accounts(router: &Router, token: Option<&str>) -> (StatusCode, Value) {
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
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    pool.create_account(Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        None,
        None,
    ))
    .await?;

    // ----- Execute
    let (status, body) = list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(body["accounts"][0]["providerId"], "test");
    assert_eq!(body["accounts"][0]["accountId"], "provider-user");

    // Database - Account record
    let accounts = pool.find_accounts_by_user_id(&user.id.to_string()).await?;
    assert_eq!(accounts.len(), 1);

    Ok(())
}

#[tokio::test]
async fn list_accounts_returns_empty_list_when_no_accounts_exist()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accounts"], serde_json::json!([]));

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
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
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
    let user_id = account.user_id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, body) = list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accounts"][0]["id"], account_id);
    assert_eq!(body["accounts"][0]["providerId"], "test");
    assert_eq!(body["accounts"][0]["accountId"], "provider-user");
    assert_eq!(body["accounts"][0]["userId"], user_id);
    assert!(body["accounts"][0]["createdAt"].as_str().is_some());
    assert!(body["accounts"][0]["updatedAt"].as_str().is_some());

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
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    pool.create_account(Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        None,
        Some("openid email profile".to_owned()),
    ))
    .await?;

    // ----- Execute
    let (status, body) = list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["accounts"][0]["scopes"],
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
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    pool.create_account(Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        None,
        None,
    ))
    .await?;

    // ----- Execute
    let (status, body) = list_accounts(&router, Some(&token)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body["accounts"][0]["scopes"].is_null());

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
    let (status, _) = list_accounts(&router, None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}
