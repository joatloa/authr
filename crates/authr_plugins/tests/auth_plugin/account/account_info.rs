use std::error::Error;

use authr_core::AuthrPool;
use authr_oauth::SocialProviders;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::account::ACCOUNT_INFO_PATH,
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
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, TEST_EMAIL, create_pool, operations::sign_up,
    },
    utils::{log::init_tracing, oauth::MockOAuth},
};

async fn account_info(router: &Router, token: &str, account_id: &str) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::get()
        .uri(format!(
            "{}{}{}?accountId={account_id}",
            BACKEND_ORIGIN, BASE_PATH, ACCOUNT_INFO_PATH
        ))
        .insert_header(("cookie", format!("authr_session={token}")));

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}

// -------------------- Provider Account Information --------------------

#[tokio::test]
async fn account_info_returns_provider_user_information() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user-123".to_owned(),
        Some("test-access-token".to_owned()),
        None,
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, body) = account_info(&router, &token, &account_id).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], "provider-user-123");
    assert_eq!(body["name"], "Test User");
    assert_eq!(body["email"], TEST_EMAIL);
    assert_eq!(body["image"], "https://example.com/avatar.png");
    assert_eq!(body["emailVerified"], true);

    // OAuth provider interaction
    oauth.assert_user_info_requested().await;

    Ok(())
}

#[tokio::test]
async fn account_info_rejects_account_not_found() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, _) = account_info(&router, &token, "unknown-account").await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn account_info_rejects_account_owned_by_another_user()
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
    let other = crate::utils::fixtures::seed_user(pool, "other@example.com").await;
    let account = Account::new_social(
        other.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("access-token".to_owned()),
        None,
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, _) = account_info(&router, &token, &account_id).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn account_info_rejects_missing_access_token() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    pool.create_account(account).await?;

    // ----- Execute
    let (status, _) = account_info(&router, &token, &account_id).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn account_info_rejects_missing_provider_client() -> Result<(), Box<dyn Error + Send + Sync>>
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
    let account = Account::new_social(
        user.id,
        "missing-provider".to_owned(),
        "provider-user".to_owned(),
        Some("access-token".to_owned()),
        None,
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, _) = account_info(&router, &token, &account_id).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn account_info_returns_oauth_error_when_profile_lookup_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth =
        MockOAuth::with_responses(200, crate::utils::oauth::TOKEN_RESPONSE, 500, "{}").await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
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
        Some("test-access-token".to_owned()),
        None,
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, _) = account_info(&router, &token, &account_id).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

// -------------------- Access Token Refresh --------------------

#[tokio::test]
async fn account_info_refreshes_expiring_access_token() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user-123".to_owned(),
        Some("expired-access-token".to_owned()),
        Some("test-refresh-token".to_owned()),
        Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, body) = account_info(&router, &token, &account_id).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], "provider-user-123");

    // Database - Account record
    let account = pool.find_account_by_id(&account_id).await?.unwrap();
    assert_eq!(account.access_token.as_deref(), Some("test-access-token"));

    // OAuth provider interaction
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;

    Ok(())
}

#[tokio::test]
async fn account_info_does_not_refresh_valid_access_token()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth =
        MockOAuth::with_responses(500, "{}", 200, crate::utils::oauth::USER_INFO_RESPONSE).await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user-123".to_owned(),
        Some("test-access-token".to_owned()),
        Some("test-refresh-token".to_owned()),
        Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    pool.create_account(account).await?;

    // ----- Execute
    let (status, _) = account_info(&router, &token, &account_id).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Account record
    let account = pool.find_account_by_id(&account_id).await?.unwrap();
    assert_eq!(account.access_token.as_deref(), Some("test-access-token"));

    // OAuth provider interaction
    oauth.assert_user_info_requested().await;

    Ok(())
}
