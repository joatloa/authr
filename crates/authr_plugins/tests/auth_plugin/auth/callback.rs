use std::error::Error;

use authr_core::AuthrStore;
use authr_oauth::{OAuthTransaction, SocialProviders};
use authr_plugins::{
    auth::{
        cookies::oauth_binding_cookie_name,
        database::operations::AuthDatabaseOperations,
        handlers::auth::{
            OAUTH_CALLBACK_PATH, OAuthCallbackError, OAuthCallbackFlow, identify_oauth_callback,
        },
        types::Verification,
    },
    common::SqlxPool,
};
use chrono::{Duration, Utc};
use serde_json::Value;
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, create_pool},
    utils::{fixtures::seed_oauth_transaction, log::init_tracing, oauth::MockOAuth},
};

pub async fn request_oauth_callback(
    router: &Router,
    query: &str,
    binding_token: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Build request
    let mut request = TestRequest::get()
        .uri(format!(
            "{}{}{}/test?{query}",
            BACKEND_ORIGIN,
            BASE_PATH,
            OAUTH_CALLBACK_PATH.trim_end_matches("/{provider}")
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

    if let Some(state) = query
        .split('&')
        .find_map(|parameter| parameter.strip_prefix("state="))
        && let Some(binding_token) = binding_token
    {
        request = request.insert_header((
            "cookie",
            format!("{}={binding_token}", oauth_binding_cookie_name(state)),
        ));
    }

    // ----- Execute request
    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap();

    (status, headers, body)
}

// -------------------- Request Validation --------------------

#[tokio::test]
async fn callback_rejects_missing_state() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    let (status, _, _) = request_oauth_callback(&router, "code=test-code", None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

// -------------------- OAuth Transaction Validation --------------------

#[tokio::test]
async fn callback_rejects_unknown_oauth_transaction() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    let (status, _, _) =
        request_oauth_callback(&router, "code=test-code&state=unknown-state", None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn oauth_callback_rejects_expired_transaction() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // Expired OAuth transaction
    store.create_verification(Verification::new(
        "oauth:expired-state".to_owned(),
        "{}".to_owned(),
        Utc::now() - Duration::minutes(1),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) =
        request_oauth_callback(&router, "code=test-code&state=expired-state", None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn oauth_callback_rejects_malformed_transaction() -> Result<(), Box<dyn Error + Send + Sync>>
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // Malformed OAuth transaction
    store.create_verification(Verification::new(
        "oauth:malformed-state".to_owned(),
        "not-json".to_owned(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) =
        request_oauth_callback(&router, "code=test-code&state=malformed-state", None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn oauth_callback_rejects_provider_mismatch() -> Result<(), Box<dyn Error + Send + Sync>> {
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

    // OAuth transaction for a different provider
    let transaction = OAuthTransaction {
        provider_id: "another-provider".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: None,
        browser_binding_hash: "unused".to_owned(),
    };
    store.create_verification(Verification::new(
        "oauth:mismatched-state".to_owned(),
        serde_json::to_string(&transaction)?,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) =
        request_oauth_callback(&router, "code=test-code&state=mismatched-state", None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

// -------------------- Browser Binding Validation --------------------

#[tokio::test]
async fn oauth_callback_rejects_missing_browser_binding() -> Result<(), Box<dyn Error + Send + Sync>>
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // OAuth transaction with an expected browser binding
    let transaction = OAuthTransaction {
        provider_id: "test".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: None,
        browser_binding_hash: store.hash_session_token("expected-binding")?,
    };
    store.create_verification(Verification::new(
        "oauth:missing-binding".to_owned(),
        serde_json::to_string(&transaction)?,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) =
        request_oauth_callback(&router, "code=test-code&state=missing-binding", None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn oauth_callback_rejects_invalid_browser_binding() -> Result<(), Box<dyn Error + Send + Sync>>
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // OAuth transaction with an expected browser binding
    let transaction = OAuthTransaction {
        provider_id: "test".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: None,
        browser_binding_hash: store.hash_session_token("expected-binding")?,
    };
    store.create_verification(Verification::new(
        "oauth:invalid-binding".to_owned(),
        serde_json::to_string(&transaction)?,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) =
        request_oauth_callback(&router, "code=test-code&state=invalid-binding", None).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

// -------------------- Transaction Consumption --------------------

#[tokio::test]
async fn oauth_callback_consumes_transaction() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    let binding = "matching-browser-binding";

    // OAuth transaction with a matching browser binding
    let transaction = OAuthTransaction {
        provider_id: "test".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: None,
        browser_binding_hash: store.hash_session_token(binding)?,
    };
    store.create_verification(Verification::new(
        "oauth:consume-state".to_owned(),
        serde_json::to_string(&transaction)?,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) =
        request_oauth_callback(&router, "state=consume-state", Some(binding)).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Database - OAuth transaction
    assert!(
        store.find_verification_by_identifier("oauth:consume-state")
            .await?
            .is_none()
    );

    Ok(())
}

// -------------------- Provider Errors --------------------

#[tokio::test]
async fn oauth_callback_returns_provider_error() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    seed_oauth_transaction(store, "provider-error", "binding").await?;

    // ----- Execute
    let (status, _, body) = request_oauth_callback(
        &router,
        "state=provider-error&error=access_denied&error_description=User%20cancelled",
        Some("binding"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "access_denied");
    assert_eq!(body["errorDescription"], "User cancelled");

    Ok(())
}

#[tokio::test]
async fn oauth_callback_removes_binding_cookie_on_provider_error()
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    seed_oauth_transaction(store, "provider-error-cookie", "binding").await?;

    // ----- Execute
    let (_, headers, _) = request_oauth_callback(
        &router,
        "state=provider-error-cookie&error=access_denied",
        Some("binding"),
    )
    .await;

    // ----- Verify

    // Browser binding cookie
    assert_eq!(
        headers
            .get("set-cookie")
            .unwrap()
            .to_str()?
            .contains("authr_oauth_provider-error-cookie="),
        true
    );
    assert!(
        headers
            .get("set-cookie")
            .unwrap()
            .to_str()?
            .contains("Max-Age=0")
    );

    Ok(())
}

#[tokio::test]
async fn oauth_callback_rejects_missing_authorization_code()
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    seed_oauth_transaction(store, "missing-code", "binding").await?;

    // ----- Execute
    let (status, _, _) =
        request_oauth_callback(&router, "state=missing-code", Some("binding")).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Database - OAuth transaction
    assert!(
        store.find_verification_by_identifier("oauth:missing-code")
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn oauth_callback_handles_token_exchange_failure() -> Result<(), Box<dyn Error + Send + Sync>>
{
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    seed_oauth_transaction(store, "token-exchange-failure", "binding").await?;

    // ----- Execute
    let (status, _, body) = request_oauth_callback(
        &router,
        "state=token-exchange-failure&code=test-code",
        Some("binding"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "token_exchange_failed");

    // OAuth provider interaction
    oauth.assert_token_requested().await;

    Ok(())
}

#[tokio::test]
async fn oauth_callback_handles_provider_user_info_failure()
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

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    seed_oauth_transaction(store, "user-info-failure", "binding").await?;

    // ----- Execute
    let (status, _, body) = request_oauth_callback(
        &router,
        "state=user-info-failure&code=test-code",
        Some("binding"),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "user_info_failed");

    // OAuth provider interaction
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;

    Ok(())
}

// -------------------- OAuth Callback Flow Identification --------------------

#[tokio::test]
async fn identify_oauth_callback_returns_sign_in_for_sign_in_transaction()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    seed_oauth_transaction(&store, "sign-in-state", "binding-token").await?;

    // ----- Execute
    let flow = identify_oauth_callback(&store, "sign-in-state").await?;

    // ----- Verify

    // OAuth callback flow
    assert_eq!(flow, OAuthCallbackFlow::SignIn);

    Ok(())
}

#[tokio::test]
async fn identify_oauth_callback_returns_link_account_for_link_transaction()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let transaction = OAuthTransaction {
        provider_id: "test".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: Some(authr_oauth::OAuthLinkTransaction {
            user_id: uuid::Uuid::new_v4(),
            session_id: uuid::Uuid::new_v4(),
        }),
        browser_binding_hash: "binding-hash".to_owned(),
    };
    store.create_verification(Verification::new(
        "oauth:link-state".to_owned(),
        serde_json::to_string(&transaction)?,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let flow = identify_oauth_callback(&store, "link-state").await?;

    // ----- Verify

    // OAuth callback flow
    assert_eq!(flow, OAuthCallbackFlow::LinkAccount);

    Ok(())
}

#[tokio::test]
async fn identify_oauth_callback_rejects_unknown_state() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    // ----- Execute
    let result = identify_oauth_callback(&store, "unknown-state").await;

    // ----- Verify

    // Response
    assert!(matches!(
        result,
        Err(OAuthCallbackError::InvalidVerificationToken)
    ));

    Ok(())
}

#[tokio::test]
async fn identify_oauth_callback_rejects_malformed_transaction()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    store.create_verification(Verification::new(
        "oauth:malformed-identify".to_owned(),
        "not-json".to_owned(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let result = identify_oauth_callback(&store, "malformed-identify").await;

    // ----- Verify

    // Response
    assert!(matches!(
        result,
        Err(OAuthCallbackError::InvalidVerificationToken)
    ));

    Ok(())
}

#[tokio::test]
async fn identify_oauth_callback_rejects_expired_transaction()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let transaction = OAuthTransaction {
        provider_id: "test".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: None,
        browser_binding_hash: "binding-hash".to_owned(),
    };
    store.create_verification(Verification::new(
        "oauth:expired-identify".to_owned(),
        serde_json::to_string(&transaction)?,
        Utc::now() - Duration::minutes(1),
    ))
    .await?;

    // ----- Execute
    let result = identify_oauth_callback(&store, "expired-identify").await;

    // ----- Verify

    // Response
    assert!(matches!(
        result,
        Err(OAuthCallbackError::InvalidVerificationToken)
    ));

    Ok(())
}
