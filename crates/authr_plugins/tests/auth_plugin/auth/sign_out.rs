use std::error::Error;

use authr_core::AuthrStore;
use authr_oauth::SocialProviders;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations, handlers::auth::SIGN_OUT_PATH, types::User,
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
    utils::{fixtures::seed_oidc_account, log::init_tracing, oidc::MockOidc, requests::set_cookie},
};

pub async fn request_sign_out(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!("{}{}{}", BACKEND_ORIGIN, BASE_PATH, SIGN_OUT_PATH))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap();

    (status, headers, body)
}

// -------------------- Session Consumption --------------------

#[tokio::test]
async fn sign_out_consumes_current_session() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, _, _) = request_sign_out(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Session record
    assert!(store.find_session_by_token(&token).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn sign_out_clears_session_cookie() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    // ----- Execute
    let (status, headers, _) = request_sign_out(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Cookies
    let cookie = set_cookie(&headers).expect("session cookie should be cleared");
    assert!(cookie.contains("authr_session="));
    assert!(cookie.to_ascii_lowercase().contains("max-age=0"));

    Ok(())
}

#[tokio::test]
async fn sign_out_succeeds_without_session_cookie() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, headers, body) = request_sign_out(&router, None, json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(body["url"].is_null());
    assert!(body["redirect"].is_null());

    // Cookies
    assert!(set_cookie(&headers).is_some());

    Ok(())
}

#[tokio::test]
async fn sign_out_succeeds_when_session_not_found() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, body) =
        request_sign_out(&router, Some("unknown-session-token"), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(body["url"].is_null());
    assert!(body["redirect"].is_null());

    Ok(())
}

#[tokio::test]
async fn sign_out_succeeds_when_session_consumption_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let response = sign_up(&router).await?;
    let token = response.token.unwrap();

    store.pool().close().await;

    // ----- Execute
    let (status, _, body) = request_sign_out(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(body["url"].is_null());

    Ok(())
}

// -------------------- Request Validation --------------------

#[tokio::test]
async fn sign_out_rejects_invalid_request_origin() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{SIGN_OUT_PATH}"))
        .insert_header(("origin", "https://evil.example"))
        .set_json(json!({}));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn sign_out_rejects_disallowed_callback_url() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, body) = request_sign_out(
        &router,
        None,
        json!({"callbackURL": "https://evil.example/after"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "Invalid callback URL");

    Ok(())
}

#[tokio::test]
async fn sign_out_rejects_malformed_resolved_callback_url()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, body) = request_sign_out(
        &router,
        None,
        json!({"callbackURL": "https://app.example.com:99999/%"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "Invalid callback URL");

    Ok(())
}

// -------------------- Provider Logout --------------------

#[tokio::test]
async fn sign_out_does_not_create_provider_logout_url_without_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oidc.provider()]);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = User::new("Test User".to_owned(), TEST_EMAIL.to_owned(), false, None);
    store.create_user(user.clone()).await?;
    seed_oidc_account(&store, &user, "test-oidc").await?;

    // ----- Execute
    let (status, headers, body) = request_sign_out(&router, None, json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(body["url"].is_null());
    assert!(body["redirect"].is_null());
    assert!(headers.get("location").is_none());

    Ok(())
}

#[tokio::test]
async fn sign_out_returns_provider_logout_url_without_redirect()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oidc.provider()]);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let response = sign_up(&router).await?;
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    seed_oidc_account(&store, &user, "test-oidc").await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, headers, body) =
        request_sign_out(&router, Some(&token), json!({"disableRedirect": true})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["redirect"], false);
    let logout_url = body["url"].as_str().expect("logout URL should be returned");
    assert!(logout_url.starts_with(&format!("{}/logout", oidc.url())));
    assert!(headers.get("location").is_none());

    Ok(())
}

#[tokio::test]
async fn sign_out_redirects_to_provider_logout_url() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oidc.provider()]);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let response = sign_up(&router).await?;
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    seed_oidc_account(&store, &user, "test-oidc").await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, headers, body) = request_sign_out(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["redirect"], true);

    // Redirect
    let location = headers
        .get("location")
        .expect("logout redirect should be set")
        .to_str()?;
    assert!(location.starts_with(&format!("{}/logout", oidc.url())));

    Ok(())
}

#[tokio::test]
async fn sign_out_passes_state_to_provider_logout() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::new().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oidc.provider()]);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let response = sign_up(&router).await?;
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    seed_oidc_account(&store, &user, "test-oidc").await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, _, body) = request_sign_out(
        &router,
        Some(&token),
        json!({"disableRedirect": true, "state": "custom-state"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);

    // Provider logout URL
    let logout_url = url::Url::parse(body["url"].as_str().unwrap())?;
    assert!(
        logout_url
            .query_pairs()
            .any(|(key, value)| { key == "state" && value == "custom-state" })
    );

    Ok(())
}

#[tokio::test]
async fn sign_out_returns_success_without_provider_logout_url()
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
    let (status, headers, body) = request_sign_out(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(body["url"].is_null());
    assert!(body["redirect"].is_null());
    assert!(headers.get("location").is_none());

    Ok(())
}

#[tokio::test]
async fn sign_out_returns_success_when_provider_logout_cannot_be_created()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::without_end_session_endpoint().await;
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.social_providers = SocialProviders::new([oidc.provider()]);
        })
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let response = sign_up(&router).await?;
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    seed_oidc_account(&store, &user, "test-oidc").await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, _, body) = request_sign_out(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(body["url"].is_null());
    assert!(body["redirect"].is_null());

    Ok(())
}
