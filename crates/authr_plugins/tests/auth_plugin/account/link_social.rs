use std::error::Error;

use authr_core::AuthrStore;
use authr_oauth::{OAuthTransaction, SocialProviders};
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        handlers::account::{LINK_SOCIAL_PATH, VERIFICATION_PREFIX_ACCOUNT_LINKING},
    },
    common::SqlxPool,
};
use serde_json::{Value, json};
use uniroute::{
    HeaderMap, Router, StatusCode,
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
        oauth::MockOAuth,
    },
};

async fn request_link_social(
    router: &Router,
    token: &str,
    origin: &str,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, LINK_SOCIAL_PATH
        ))
        .insert_header(("origin", origin))
        .insert_header(("cookie", format!("authr_session={token}")))
        .set_json(body);

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap_or(Value::Null);

    (status, headers, body)
}

// -------------------- Authorization URL --------------------

#[tokio::test]
async fn link_social_returns_authorization_url_without_redirect()
-> Result<(), Box<dyn Error + Send + Sync>> {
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

    // ----- Execute
    let (status, _, body) = request_link_social(
        &router,
        &token,
        FRONTEND_ORIGIN,
        json!({"provider":"test","disableRedirect":true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    let url = url::Url::parse(body["url"].as_str().unwrap())?;
    assert_eq!(url.path(), "/authorize");
    assert!(url.query_pairs().any(|(key, _)| key == "state"));

    Ok(())
}

#[tokio::test]
async fn link_social_redirects_to_provider() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // ----- Execute
    let (status, headers, _) =
        request_link_social(&router, &token, FRONTEND_ORIGIN, json!({"provider":"test"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FOUND);

    // Redirect
    assert!(
        headers
            .get("location")
            .unwrap()
            .to_str()?
            .starts_with(&format!("{}/authorize", oauth.url()))
    );

    Ok(())
}

// -------------------- Request Validation --------------------

#[tokio::test]
async fn link_social_rejects_disabled_linking() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.security.account.linking_enabled = false;
        })
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, _, _) = request_link_social(
        &router,
        &token,
        FRONTEND_ORIGIN,
        json!({"provider":"test","disableRedirect":true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn link_social_rejects_invalid_request_origin() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // ----- Execute
    let (status, _, _) = request_link_social(
        &router,
        &token,
        "https://evil.example",
        json!({"provider":"test","disableRedirect":true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn link_social_rejects_disallowed_callback_url() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // ----- Execute
    let (status, _, _) = request_link_social(
        &router,
        &token,
        FRONTEND_ORIGIN,
        json!({"provider":"test","disableRedirect":true,"callbackURL":"https://evil.example/after"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn link_social_rejects_unknown_provider() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, _, _) = request_link_social(
        &router,
        &token,
        FRONTEND_ORIGIN,
        json!({"provider":"unknown","disableRedirect":true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

// -------------------- OAuth Transaction and Scopes --------------------

#[tokio::test]
async fn link_social_uses_custom_scopes() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // ----- Execute
    let (_, _, body) = request_link_social(
        &router,
        &token,
        FRONTEND_ORIGIN,
        json!({"provider":"test","disableRedirect":true,"scopes":["openid","email"]}),
    )
    .await;

    // ----- Verify

    // Authorization URL scopes
    let url = url::Url::parse(body["url"].as_str().unwrap())?;
    let scopes = url
        .query_pairs()
        .find(|(key, _)| key == "scope")
        .unwrap()
        .1
        .into_owned();
    assert!(scopes.contains("openid"));
    assert!(scopes.contains("email"));
    assert!(!scopes.contains("profile"));

    Ok(())
}

#[tokio::test]
async fn link_social_stores_link_transaction() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (_, _, body) = request_link_social(
        &router,
        &token,
        FRONTEND_ORIGIN,
        json!({"provider":"test","disableRedirect":true, "callbackURL":"https://app.example.com/after"}),
    )
    .await;

    // ----- Verify

    // OAuth transaction
    let url = url::Url::parse(body["url"].as_str().unwrap())?;
    let state = url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();
    let verification = store
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_ACCOUNT_LINKING}{state}"))
        .await?
        .unwrap();
    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)?;
    assert_eq!(transaction.provider_id, "test");
    assert_eq!(
        transaction.callback_url.as_deref(),
        Some("https://app.example.com/after")
    );
    assert!(transaction.link.is_some());

    Ok(())
}

#[tokio::test]
async fn link_social_sets_browser_binding_cookie() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // ----- Execute
    let (status, headers, body) = request_link_social(
        &router,
        &token,
        FRONTEND_ORIGIN,
        json!({"provider":"test","disableRedirect":true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Browser binding cookie
    let url = url::Url::parse(body["url"].as_str().unwrap())?;
    let state = url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();
    let cookie = headers.get("set-cookie").unwrap().to_str()?;
    assert!(cookie.contains(&format!("authr_oauth_{state}=")));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("Secure"));

    Ok(())
}
