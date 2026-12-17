use std::error::Error;

use authr_core::AuthrStore;
use authr_oauth::SocialProviders;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::account::GET_ACCESS_TOKEN_PATH,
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
        fixtures::{seed_social_account, seed_user},
        log::init_tracing,
        oauth::{MockOAuth, USER_INFO_RESPONSE},
    },
};

async fn request_get_access_token(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, GET_ACCESS_TOKEN_PATH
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

// -------------------- Existing Account Tokens --------------------

#[tokio::test]
async fn get_access_token_returns_existing_tokens() -> Result<(), Box<dyn Error + Send + Sync>> {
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
        Some("access-token".to_owned()),
        Some("refresh-token".to_owned()),
        Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        None,
        Some("openid email".to_owned()),
        Some("id-token".to_owned()),
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_get_access_token(&router, Some(&token), json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accessToken"], "access-token");
    assert!(body["accessTokenExpiresAt"].as_str().is_some());
    assert_eq!(body["idToken"], "id-token");
    assert_eq!(body["scopes"], json!(["openid", "email"]));

    Ok(())
}

#[tokio::test]
async fn get_access_token_returns_null_optional_values() -> Result<(), Box<dyn Error + Send + Sync>>
{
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
        request_get_access_token(&router, Some(&token), json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body["accessToken"].is_null());
    assert!(body["accessTokenExpiresAt"].is_null());
    assert!(body["idToken"].is_null());
    assert!(body["scopes"].is_null());

    Ok(())
}

#[tokio::test]
async fn get_access_token_rejects_unknown_account() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, _) = request_get_access_token(
        &router,
        Some(&token),
        json!({"accountId": "unknown-account"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn get_access_token_rejects_account_owned_by_another_user()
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
    let (status, _) = request_get_access_token(
        &router,
        Some(&token),
        json!({"accountId": other_account.id}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Database - Account record
    assert_eq!(
        store.find_accounts_by_user_id(&other_user.id.to_string())
            .await?
            .len(),
        1
    );

    Ok(())
}

// -------------------- Access Token Refresh --------------------

#[tokio::test]
async fn get_access_token_refreshes_expiring_token() -> Result<(), Box<dyn Error + Send + Sync>> {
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
        Some("expired-access-token".to_owned()),
        Some("test-refresh-token".to_owned()),
        Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_get_access_token(&router, Some(&token), json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accessToken"], "test-access-token");

    // Database - Account record
    let account = store.find_account_by_id(&account_id).await?.unwrap();
    assert_eq!(account.access_token.as_deref(), Some("test-access-token"));

    // OAuth provider interaction
    oauth.assert_token_requested().await;

    Ok(())
}

#[tokio::test]
async fn get_access_token_does_not_refresh_valid_token() -> Result<(), Box<dyn Error + Send + Sync>>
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
        Some("test-valid-token".to_owned()),
        Some("test-refresh-token".to_owned()),
        Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_get_access_token(&router, Some(&token), json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accessToken"], "test-valid-token");

    // Database - Account record
    let account = store.find_account_by_id(&account_id).await?.unwrap();
    assert_eq!(account.access_token.as_deref(), Some("test-valid-token"));

    Ok(())
}

#[tokio::test]
async fn get_access_token_returns_refreshed_token() -> Result<(), Box<dyn Error + Send + Sync>> {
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
        Some("expired-access-token".to_owned()),
        Some("test-refresh-token".to_owned()),
        Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, body) =
        request_get_access_token(&router, Some(&token), json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accessToken"], "test-access-token");
    assert!(body["accessTokenExpiresAt"].as_str().is_some());

    Ok(())
}

#[tokio::test]
async fn get_access_token_propagates_refresh_errors() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::with_responses(500, "{}", 200, USER_INFO_RESPONSE).await;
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
        Some("expired-access-token".to_owned()),
        Some("test-refresh-token".to_owned()),
        Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
        None,
        None,
        None,
    );
    let account_id = account.id.to_string();
    store.create_account(account).await?;

    // ----- Execute
    let (status, _) =
        request_get_access_token(&router, Some(&token), json!({"accountId": account_id})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    Ok(())
}
