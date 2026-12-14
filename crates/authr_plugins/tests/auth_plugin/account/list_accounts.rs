use std::error::Error;

use authr_core::AuthrPool;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        types::{Account, Session, User},
    },
    common::SqlxPool,
};
use serde_json::Value;
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{BACKEND_ORIGIN, create_authr, create_pool},
    utils::{log::init_tracing, with_auth},
};

const LIST_ACCOUNTS_PATH: &str = "/api/list-accounts";

async fn router_with_authenticated_user() -> Result<(Router, String), Box<dyn Error + Send + Sync>>
{
    let router = with_auth(create_authr(create_pool().await?, |_| {})?, |_| {})
        .build()
        .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool
        .create_user(User::new(
            "List Accounts User".to_owned(),
            "list-accounts@example.com".to_owned(),
            true,
            None,
        ))
        .await?;
    let session = pool
        .create_session(Session::new(user.id, None, None), chrono::Duration::days(1))
        .await?;
    Ok((router, session.token))
}

async fn list_accounts(router: &Router, token: &str) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::get()
        .uri(format!("{BACKEND_ORIGIN}{LIST_ACCOUNTS_PATH}"))
        .insert_header(("cookie", format!("authr_session={token}")));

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
    let (router, token) = router_with_authenticated_user().await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool
        .find_user_by_email("list-accounts@example.com")
        .await?
        .unwrap();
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
    let (status, body) = list_accounts(&router, &token).await;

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
    let (router, token) = router_with_authenticated_user().await?;

    // ----- Execute
    let (status, body) = list_accounts(&router, &token).await;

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
    let (router, token) = router_with_authenticated_user().await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool
        .find_user_by_email("list-accounts@example.com")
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
    let user_id = account.user_id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, body) = list_accounts(&router, &token).await;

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
    let (router, token) = router_with_authenticated_user().await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool
        .find_user_by_email("list-accounts@example.com")
        .await?
        .unwrap();
    pool.create_account(Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        Some("openid email profile".to_owned()),
        None,
    ))
    .await?;

    // ----- Execute
    let (status, body) = list_accounts(&router, &token).await;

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
    let (router, token) = router_with_authenticated_user().await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool
        .find_user_by_email("list-accounts@example.com")
        .await?
        .unwrap();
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
    let (status, body) = list_accounts(&router, &token).await;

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
    let router = with_auth(create_authr(create_pool().await?, |_| {})?, |_| {})
        .build()
        .await?;

    // ----- Execute
    let request = TestRequest::get().uri(format!("{BACKEND_ORIGIN}{LIST_ACCOUNTS_PATH}"));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    Ok(())
}
