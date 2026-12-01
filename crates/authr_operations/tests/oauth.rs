use chrono::{Duration, Utc};

use authr_common::types::Verification;
use authr_core::error::AuthrCoreError;
use authr_operations::auth::oauth::{
    OAuthCallbackInput, OAuthCallbackResult, SignInSocialInput, VERIFICATION_PREFIX_OAUTH,
    callback, sign_in_social,
};

mod common;
use crate::common::{
    REQUEST_ORIGIN, TEST_EMAIL, TEST_IP_ADRESS, TEST_NAME, TEST_USER_AGENT, log::init_tracing,
    metadata_config, oauth::MockOAuth,
};

// -------------------- Constants --------------------

const CALLBACK_URL: &str = "https://app.example.com/dashboard";

// -------------------- Sign-in --------------------

#[tokio::test]
async fn sign_in_social_returns_authorization_url_and_browser_binding() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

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
    assert_eq!(
        query.get("redirect_uri").unwrap(),
        "https://app.example.com/api/auth/callback/test"
    );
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
    let result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "unknown".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
            scopes: None,
        },
    )
    .await;

    // ----- Verify error
    assert!(matches!(result, Err(AuthrCoreError::ProviderNotFound(_))));
}

// ----- Callback URL

#[tokio::test]
async fn sign_in_social_resolves_relative_callback_url() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("/settings?tab=accounts#linked".to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify transaction
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("oauth:{}", result.state))
        .await
        .unwrap()
        .unwrap();
    let transaction: authr_oauth::OAuthTransaction =
        serde_json::from_str(&verification.value).unwrap();

    assert_eq!(
        transaction.callback_url.as_deref(),
        Some((REQUEST_ORIGIN.to_owned() + "/settings?tab=accounts#linked").as_str())
    );
}

#[tokio::test]
async fn sign_in_social_rejects_disallowed_callback_url() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("https://untrusted.example.net/continue".to_owned()),
            scopes: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

#[tokio::test]
async fn sign_in_social_rejects_malformed_request_origin() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: "not a URL".to_owned(),
            callback_url: None,
            scopes: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidRequestOrigin)));
}

// -------------------- Callback --------------------

#[tokio::test]
async fn callback_authenticates_user_and_creates_account_and_session() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    let (user, session) = match callback_result {
        OAuthCallbackResult::Authenticated {
            callback_url,
            user,
            session,
        } => {
            assert_eq!(callback_url.as_deref(), Some(CALLBACK_URL));

            (user, session)
        }
        OAuthCallbackResult::RedirectError { error, description } => {
            panic!("Expected authenticated result, got error `{error}`: {description:?}")
        }
    };

    assert_eq!(user.email, TEST_EMAIL);
    assert_eq!(user.name, TEST_NAME);
    assert!(user.email_verified);
    assert_eq!(session.user_id, user.id);
    assert_eq!(session.ip_address.as_deref(), Some(TEST_IP_ADRESS));
    assert_eq!(session.user_agent.as_deref(), Some(TEST_USER_AGENT));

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
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Try callback with incorrect browser binding
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some("incorrect-browser-binding".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify rejection
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "invalid_state"
    ));

    // ----- Retry with the correct browser binding
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify successful retry
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::Authenticated { .. }
    ));
}

// ----- Token exchange failure

#[tokio::test]
async fn callback_returns_error_when_token_exchange_fails() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::with_responses(400, r#"{"error":"invalid_grant"}"#, 200, r#"{}"#).await;
    let ctx = oauth.create_context().await;

    // ----- Start sign-in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify error
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "token_exchange_failed"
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
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify rejection
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "email_not_verified"
    ));

    // ----- Verify HTTP requests
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;
}

// ----- Request Origin

#[tokio::test]
async fn callback_rejects_malformed_request_origin_without_consuming_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ---- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: "not a URL".to_owned(),
        },
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        callback_result,
        Err(AuthrCoreError::InvalidRequestOrigin)
    ));

    // ----- Verify transaction remains available
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", sign_in_result.state);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

// ----- Callback Variations

#[tokio::test]
async fn callback_rejects_missing_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ----- Process callback
    let result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: None,
            browser_binding_token: Some("unused-binding".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "state_not_found"
    ));
}

#[tokio::test]
async fn callback_rejects_missing_browser_binding_without_consuming_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: None,
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "invalid_state"
    ));

    // ----- Verify transaction remains available
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", sign_in_result.state);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn callback_rejects_provider_mismatch_without_consuming_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "another-provider".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "provider_mismatch"
    ));

    // ----- Verify transaction remains available
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", sign_in_result.state);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn callback_returns_provider_authorization_error_and_consumes_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: None,
            error: Some("access_denied".to_owned()),
            error_description: Some("The user cancelled authorization".to_owned()),
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, description: Some(description) }
            if error == "access_denied" && description == "The user cancelled authorization"
    ));

    // ----- Verify transaction consumption
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", sign_in_result.state);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn callback_rejects_missing_authorization_code_and_consumes_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: None,
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "code_not_found"
    ));

    // ----- Verify transaction consumption
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", sign_in_result.state);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn callback_rejects_expired_state_without_consuming_transaction() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", sign_in_result.state);

    // Expire the verification
    let verification = ctx
        .store()
        .find_verification_by_identifier(&identifier)
        .await
        .unwrap()
        .unwrap();

    ctx.store()
        .delete_verifications_by_identifier(&identifier)
        .await
        .unwrap();

    ctx.store()
        .create_verification(Verification::new(
            identifier.clone(),
            verification.value,
            Utc::now() - Duration::seconds(1),
        ))
        .await
        .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "another-provider".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "state_expired"
    ));

    // ----- Verify expired transaction remains available for cleanup
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn callback_rejects_replayed_state() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some(CALLBACK_URL.to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_input = OAuthCallbackInput {
        provider_id: "test".to_owned(),
        code: Some("test-authorization-code".to_owned()),
        error: None,
        error_description: None,
        state: Some(sign_in_result.state.clone()),
        browser_binding_token: Some(sign_in_result.browser_binding_token),
        request_origin: REQUEST_ORIGIN.to_owned(),
    };

    let callback_result = callback(&ctx, callback_input.clone(), metadata_config())
        .await
        .unwrap();

    assert!(matches!(
        callback_result,
        OAuthCallbackResult::Authenticated { .. }
    ));

    // ----- Replay callback
    let callback_replay_result = callback(&ctx, callback_input, metadata_config())
        .await
        .unwrap();

    // ----- Verify response
    assert!(matches!(
        callback_replay_result,
        OAuthCallbackResult::RedirectError { error, .. } if error == "invalid_state"
    ));
}

#[tokio::test]
async fn callback_authenticates_user_without_application_callback_url() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    // ---- Start sign in
    let sign_in_result = sign_in_social(
        &ctx,
        SignInSocialInput {
            provider_id: "test".to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Process callback
    let callback_result = callback(
        &ctx,
        OAuthCallbackInput {
            provider_id: "test".to_owned(),
            code: Some("test-authorization-code".to_owned()),
            error: None,
            error_description: None,
            state: Some(sign_in_result.state.clone()),
            browser_binding_token: Some(sign_in_result.browser_binding_token),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        callback_result,
        OAuthCallbackResult::Authenticated {
            callback_url: None,
            ..
        }
    ));
}
