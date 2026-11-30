use url::Url;

use authr_core::{context::AuthrContext, error::AuthrCoreError};
use authr_database::redb::RedbDatabase;
use authr_operations::auth::{
    MetadataConfig,
    oauth::{
        OAuthCallbackInput, OAuthCallbackResult, SignInSocialInput, SignInSocialResult, callback,
        sign_in_social,
    },
};

mod common;
use common::oauth::MockOAuth;

use crate::common::log::init_tracing;

// -------------------- Constants --------------------

const CALLBACK_URL: &str = "https://app.example.com/dashboard";
const REDIRECT_URI: &str = "https://auth.example.com/api/auth/callback/test";

// -------------------- Helpers --------------------

fn redirect_uri() -> Url {
    Url::parse(REDIRECT_URI).unwrap()
}

fn sign_in_input() -> SignInSocialInput {
    SignInSocialInput {
        provider_id: "test".to_owned(),
        callback_url: Some(CALLBACK_URL.to_owned()),
        redirect_uri: redirect_uri(),
        scopes: None,
    }
}

async fn start_sign_in(ctx: &AuthrContext<RedbDatabase>) -> SignInSocialResult {
    sign_in_social(ctx, sign_in_input()).await.unwrap()
}

fn callback_input(state: String, browser_binding_token: String) -> OAuthCallbackInput {
    OAuthCallbackInput {
        provider_id: "test".to_owned(),
        code: Some("test-authorization-code".to_owned()),
        error: None,
        error_description: None,
        state: Some(state),
        redirect_uri: redirect_uri(),
        browser_binding_token: Some(browser_binding_token),
    }
}

fn metadata() -> MetadataConfig {
    MetadataConfig {
        ip_address: Some("127.0.0.1".to_owned()),
        user_agent: Some("Authr Tests".to_owned()),
    }
}

// -------------------- Sign-in --------------------

#[tokio::test]
async fn sign_in_social_returns_authorization_url_and_browser_binding() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let result = sign_in_social(&ctx, sign_in_input()).await.unwrap();

    // ----- Verify response
    assert!(!result.state.is_empty());
    assert!(!result.browser_binding_token.is_empty());

    // ----- Verify authorization URL
    let query: std::collections::HashMap<String, String> = result
        .authorization_url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();

    assert_eq!(
        result.authorization_url.origin().ascii_serialization(),
        oauth.url()
    );
    assert_eq!(result.authorization_url.path(), "/authorize");
    assert_eq!(query.get("client_id").unwrap(), "test-client-id");
    assert_eq!(query.get("state").unwrap(), &result.state);
    assert_eq!(query.get("redirect_uri").unwrap(), REDIRECT_URI);
    assert_eq!(query.get("code_challenge_method").unwrap(), "S256");
    assert!(query.contains_key("code_challenge"));
    assert!(query.get("scope").unwrap().contains("profile"));
    assert!(query.get("scope").unwrap().contains("email"));
}

// ----- Unknown provider

#[tokio::test]
async fn sign_in_social_rejects_unknown_provider() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let input = SignInSocialInput {
        provider_id: "unknown".to_owned(),
        ..sign_in_input()
    };

    // ----- Verify error
    assert!(matches!(
        sign_in_social(&ctx, input).await,
        Err(AuthrCoreError::ProviderNotFound(_))
    ));
}

// -------------------- Callback --------------------

#[tokio::test]
async fn callback_authenticates_user_and_creates_account_and_session() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let sign_in = start_sign_in(&ctx).await;

    // ----- Process callback
    let result = callback(
        &ctx,
        callback_input(sign_in.state, sign_in.browser_binding_token),
        metadata(),
    )
    .await
    .unwrap();

    // ----- Verify response
    let (user, session) = match result {
        OAuthCallbackResult::Authenticated {
            callback_url,
            user,
            session,
        } => {
            assert_eq!(callback_url, CALLBACK_URL);
            (user, session)
        }
        OAuthCallbackResult::RedirectError { error, description } => {
            panic!("Expected authenticated result, got error `{error}`: {description:?}")
        }
    };

    assert_eq!(user.email, "user@example.com");
    assert_eq!(user.name, "Test User");
    assert!(user.email_verified);
    assert_eq!(session.user_id, user.id);
    assert_eq!(session.ip_address.as_deref(), Some("127.0.0.1"));
    assert_eq!(session.user_agent.as_deref(), Some("Authr Tests"));

    // ----- Verify account creation
    let account = ctx
        .store()
        .find_account_by_provider("test", "provider-user-123")
        .await
        .unwrap()
        .unwrap();

    assert_eq!(account.user_id, user.id);
    assert_eq!(account.provider_id, "test");
    assert_eq!(account.account_id, "provider-user-123");
    assert_eq!(account.access_token.as_deref(), Some("test-access-token"));
    assert_eq!(account.refresh_token.as_deref(), Some("test-refresh-token"));

    // ----- Verify HTTP requests
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;
}

// ----- Browser binding

#[tokio::test]
async fn callback_rejects_invalid_browser_binding_without_consuming_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let sign_in = start_sign_in(&ctx).await;

    // ----- Try callback with incorrect browser binding
    let result = callback(
        &ctx,
        callback_input(
            sign_in.state.clone(),
            "incorrect-browser-binding".to_owned(),
        ),
        metadata(),
    )
    .await
    .unwrap();

    // ----- Verify rejection
    assert!(matches!(
        result,
        OAuthCallbackResult::RedirectError { error, .. }
            if error == "invalid_state"
    ));

    // ----- Retry with the correct browser binding
    let result = callback(
        &ctx,
        callback_input(sign_in.state, sign_in.browser_binding_token),
        metadata(),
    )
    .await
    .unwrap();

    // ----- Verify successful retry
    assert!(matches!(result, OAuthCallbackResult::Authenticated { .. }));
}

// ----- Token exchange failure

#[tokio::test]
async fn callback_returns_error_when_token_exchange_fails() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::with_responses(400, r#"{"error":"invalid_grant"}"#, 200, r#"{}"#).await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let sign_in = start_sign_in(&ctx).await;

    // ----- Process callback
    let result = callback(
        &ctx,
        callback_input(sign_in.state, sign_in.browser_binding_token),
        metadata(),
    )
    .await
    .unwrap();

    // ----- Verify error
    assert!(matches!(
        result,
        OAuthCallbackResult::RedirectError { error, .. }
            if error == "token_exchange_failed"
    ));

    // ----- Verify token request
    oauth.assert_token_requested().await;
}

// ----- Provider identity validation

#[tokio::test]
async fn callback_rejects_unverified_provider_email() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::with_responses(
        200,
        r#"{
            "access_token": "test-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "test-refresh-token",
            "scope": "profile email"
        }"#,
        200,
        r#"{
            "id": "provider-user-123",
            "name": "Test User",
            "email": "user@example.com",
            "image": null,
            "email_verified": false
        }"#,
    )
    .await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let sign_in = start_sign_in(&ctx).await;

    // ----- Process callback
    let result = callback(
        &ctx,
        callback_input(sign_in.state, sign_in.browser_binding_token),
        metadata(),
    )
    .await
    .unwrap();

    // ----- Verify rejection
    assert!(matches!(
        result,
        OAuthCallbackResult::RedirectError { error, .. }
            if error == "email_not_verified"
    ));

    // ----- Verify HTTP requests
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;
}
