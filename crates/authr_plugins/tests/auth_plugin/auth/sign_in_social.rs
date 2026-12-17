use std::error::Error;

use authr_core::AuthrStore;
use authr_oauth::SocialProviders;
use authr_plugins::{
    auth::{database::operations::AuthDatabaseOperations, handlers::auth::SIGN_IN_SOCIAL_PATH},
    common::SqlxPool,
};
use serde_json::{Value, json};
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, CALLBACK_URL, FRONTEND_ORIGIN, create_pool,
    },
    utils::{log::init_tracing, oauth::MockOAuth},
};

pub async fn request_sign_in_social(
    router: &Router,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, SIGN_IN_SOCIAL_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap();

    (status, headers, body)
}

// -------------------- Successful Authentication --------------------

#[tokio::test]
async fn sign_in_social_returns_authorization_url_without_redirect()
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

    // ----- Execute
    let (status, _, body) = request_sign_in_social(
        &router,
        json!({"provider": "test", "disableRedirect": true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Authorization URL
    let url = url::Url::parse(body["url"].as_str().unwrap())?;
    assert_eq!(url.path(), "/authorize");
    assert!(url.query_pairs().any(|(key, _)| key == "state"));

    Ok(())
}

#[tokio::test]
async fn sign_in_social_redirects_to_provider() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, SIGN_IN_SOCIAL_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(json!({"provider": "test"}));

    let response = call_service(&router, request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::FOUND);

    // Redirect
    let location = headers.get("location").unwrap().to_str()?;
    assert!(location.starts_with(&format!("{}/authorize", oauth.url())));

    Ok(())
}

#[tokio::test]
async fn sign_in_social_stores_oauth_transaction() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // ----- Execute
    let (_, _, body) = request_sign_in_social(
        &router,
        json!({"provider": "test", "disableRedirect": true, "callbackURL": CALLBACK_URL}),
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
    let transaction = store
        .find_verification_by_identifier(&format!("oauth:{state}"))
        .await?
        .expect("OAuth transaction should be persisted");
    let value: Value = serde_json::from_str(&transaction.value)?;

    assert_eq!(value["providerId"], "test");
    assert_eq!(value["callbackUrl"], CALLBACK_URL);
    assert!(
        value["codeVerifier"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert!(
        value["browserBindingHash"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );

    Ok(())
}

#[tokio::test]
async fn sign_in_social_creates_browser_binding_cookie() -> Result<(), Box<dyn Error + Send + Sync>>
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

    // ----- Execute
    let (status, headers, body) = request_sign_in_social(
        &router,
        json!({"provider": "test", "disableRedirect": true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Browser binding cookie
    let url = url::Url::parse(body["url"].as_str().unwrap())?;
    let state = url.query_pairs().find(|(key, _)| key == "state").unwrap().1;
    let cookie = headers.get("set-cookie").unwrap().to_str()?;
    assert!(cookie.contains(&format!("authr_oauth_{state}=")));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("Secure"));

    Ok(())
}

#[tokio::test]
async fn sign_in_social_uses_custom_scopes() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;

    // ----- Execute
    let (_, _, body) = request_sign_in_social(
        &router,
        json!({"provider": "test", "disableRedirect": true, "scopes": ["openid", "email"]}),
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
async fn sign_in_social_uses_default_scopes() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;

    // ----- Execute
    let (_, _, body) = request_sign_in_social(
        &router,
        json!({"provider": "test", "disableRedirect": true}),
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

    assert!(scopes.contains("profile"));
    assert!(scopes.contains("email"));

    Ok(())
}

// -------------------- URL Validation --------------------

#[tokio::test]
async fn sign_in_social_rejects_invalid_request_origin() -> Result<(), Box<dyn Error + Send + Sync>>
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

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{SIGN_IN_SOCIAL_PATH}"))
        .insert_header(("origin", "https://evil.example"))
        .set_json(json!({"provider": "test", "disableRedirect": true}));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn sign_in_social_rejects_disallowed_callback_url() -> Result<(), Box<dyn Error + Send + Sync>>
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

    // ----- Execute
    let (status, _, body) = request_sign_in_social(
        &router,
        json!({"provider": "test", "disableRedirect": true, "callbackURL": "https://evil.example/"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "Invalid callback URL");

    Ok(())
}

// -------------------- Configuration --------------------

#[tokio::test]
async fn sign_in_social_rejects_unknown_provider() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oauth.provider()]);
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _, body) = request_sign_in_social(
        &router,
        json!({"provider": "unknown", "disableRedirect": true}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("OAuth provider not found")
    );

    Ok(())
}
