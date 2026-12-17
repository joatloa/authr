use std::error::Error;

use authr_core::AuthrStore;
use authr_oauth::SocialProviders;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::account::REFRESH_TOKEN_PATH,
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
        fixtures::{seed_session, seed_user},
        log::init_tracing,
        oauth::{MockOAuth, USER_INFO_RESPONSE},
    },
};

async fn request_refresh_token(router: &Router, token: &str, body: Value) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, REFRESH_TOKEN_PATH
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

// -------------------- Token Refresh --------------------

#[tokio::test]
async fn refresh_token_refreshes_account_tokens() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("old-access-token".to_owned()),
        Some("old-refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accessToken"], "test-access-token");
    assert_eq!(body["refreshToken"], "test-refresh-token");
    assert!(body["accessTokenExpiresAt"].as_str().is_some());
    assert_eq!(body["scopes"], json!(["profile", "email"]));

    // Database - Account record
    let account = store.find_account_by_id(&account_id).await?.unwrap();
    assert_eq!(account.access_token.as_deref(), Some("test-access-token"));

    // OAuth provider interaction
    oauth.assert_token_requested().await;

    Ok(())
}

#[tokio::test]
async fn refresh_token_rejects_unknown_account() -> Result<(), Box<dyn Error + Send + Sync>> {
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
        request_refresh_token(&router, &token, json!({"accountId": "unknown-account"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn refresh_token_rejects_account_owned_by_another_user()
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
    let other = seed_user(store, "other-refresh@example.com").await;
    let account = Account::new_social(
        other.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("access-token".to_owned()),
        Some("refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, _) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Database - Account record
    assert!(store.find_account_by_id(&account_id).await?.is_some());

    Ok(())
}

#[tokio::test]
async fn refresh_token_parses_scopes() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("old-access-token".to_owned()),
        Some("old-refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["scopes"], json!(["profile", "email"]));

    Ok(())
}

#[tokio::test]
async fn refresh_token_returns_refreshed_access_token() -> Result<(), Box<dyn Error + Send + Sync>>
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("old-access-token".to_owned()),
        Some("old-refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accessToken"], "test-access-token");

    Ok(())
}

#[tokio::test]
async fn refresh_token_returns_refresh_token_and_expiry() -> Result<(), Box<dyn Error + Send + Sync>>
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("old-access-token".to_owned()),
        Some("old-refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["refreshToken"], "test-refresh-token");
    assert!(body["accessTokenExpiresAt"].as_str().is_some());

    Ok(())
}

#[tokio::test]
async fn refresh_token_returns_null_scopes_when_absent() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let token_response = r#"{"access_token":"test-access-token","token_type":"Bearer","expires_in":3600,"refresh_token":"test-refresh-token"}"#;
    let oauth = MockOAuth::with_responses(
        200,
        token_response,
        200,
        crate::utils::oauth::USER_INFO_RESPONSE,
    )
    .await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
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
        Some("old-access-token".to_owned()),
        Some("old-refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body["scopes"].is_null());

    Ok(())
}

#[tokio::test]
async fn refresh_token_propagates_refresh_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("old-access-token".to_owned()),
        Some("old-refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, _) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    Ok(())
}

#[tokio::test]
async fn refresh_token_rejects_missing_access_token_after_refresh()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let token_response =
        r#"{"token_type":"Bearer","expires_in":3600,"refresh_token":"test-refresh-token"}"#;
    let oauth = MockOAuth::with_responses(200, token_response, 200, USER_INFO_RESPONSE).await;

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user".to_owned(),
        Some("old-access-token".to_owned()),
        Some("old-refresh-token".to_owned()),
        None,
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, _) =
        request_refresh_token(&router, &token, json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    Ok(())
}
