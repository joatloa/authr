use authr_common::types::Account;
use authr_core::{config::AuthrConfig, error::AuthrCoreError};
use authr_operations::auth::{
    SignOutInput,
    email::{sign_in_email, sign_up},
    sign_out,
};

mod common;
use common::{create_context, create_context_with};
use url::Url;

use crate::common::{
    AUTH_ORIGIN, REQUEST_ORIGIN, TEST_EMAIL, TEST_PASSWORD, create_database,
    create_user_with_credential,
    log::init_tracing,
    metadata_config,
    oauth::{ACCESS_TOKEN, MockOAuth},
    oidc::MockOidc,
    sign_in_input, sign_up_input,
};

// -------------------- Sign up --------------------

#[tokio::test]
async fn sign_up_creates_user_and_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign up
    let result = sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.user.email, "test@example.com");
    assert_eq!(result.user.name, "Test User");
    assert!(result.token.is_some());
    assert!(result.session.is_some());

    // ----- Verify session creation
    let token = result.token.unwrap();
    let session = ctx.store().find_session_by_token(&token).await.unwrap();

    assert!(session.is_some());

    // ----- Verify user persistence
    let stored_user = ctx
        .store()
        .find_user_by_email("test@example.com")
        .await
        .unwrap();

    assert_eq!(stored_user.unwrap().id, result.user.id);
}

#[tokio::test]
async fn sign_up_normalizes_email_and_name() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let mut input = sign_up_input("  TEST@EXAMPLE.COM  ", "password123");
    input.name = "  Test User  ".to_string();

    // ----- Sign up
    let result = sign_up(&ctx, input, metadata_config()).await.unwrap();

    // ----- Verify response
    assert_eq!(result.user.email, "test@example.com");
    assert_eq!(result.user.name, "Test User");
}

#[tokio::test]
async fn sign_up_rejects_invalid_email() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign up
    let result = sign_up(
        &ctx,
        sign_up_input("invalid-email", "password123"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidEmail)));
}

#[tokio::test]
async fn sign_up_rejects_invalid_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign up
    let result = sign_up(
        &ctx,
        sign_up_input("test@example.com", "short"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

#[tokio::test]
async fn sign_up_rejects_empty_name() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let mut input = sign_up_input("test@example.com", "password123");
    input.name = "   ".to_string();

    // ----- Sign up
    let result = sign_up(&ctx, input, metadata_config()).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidName)));
}

#[tokio::test]
async fn sign_up_rejects_existing_email() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let input = sign_up_input("test@example.com", "password123");

    sign_up(&ctx, input.clone(), metadata_config())
        .await
        .unwrap();

    // ----- Sign up again
    let result = sign_up(&ctx, input, metadata_config()).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::UserAlreadyExists)));
}

#[tokio::test]
async fn sign_up_without_auto_sign_in_does_not_create_session() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.authentication.email_and_password.auto_sign_in = false;

    let ctx = create_context_with(create_database().await, config).await;

    // ----- Sign up
    let result = sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.token.is_none());
    assert!(result.session.is_none());
}

#[tokio::test]
async fn sign_up_rejects_when_authentication_is_disabled() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.authentication.email_and_password.enabled = false;

    let ctx = create_context_with(create_database().await, config).await;

    // ----- Sign up
    let result = sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
}

#[tokio::test]
async fn sign_up_rejects_when_registration_is_disabled() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.authentication.email_and_password.disable_sign_up = true;

    let ctx = create_context_with(create_database().await, config).await;

    // ----- Sign up
    let result = sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
}

// ----- Email Verification

#[tokio::test]
async fn sign_up_requires_verification_without_creating_session() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config
        .authentication
        .email_and_password
        .require_email_verification = true;
    config.authentication.email_verification.enabled = true;
    config.authentication.email_verification.send_on_sign_up = false;

    let ctx = create_context_with(create_database().await, config).await;

    // ----- Sign up
    let result = sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.token.is_none());
    assert!(result.session.is_none());
}

// ----- Request Origin

#[tokio::test]
async fn sign_up_uses_fallback_for_unsupported_request_scheme() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let mut input = sign_up_input(TEST_EMAIL, TEST_PASSWORD);
    input.request_origin = "ftp://app.example.com".to_owned();

    // ----- Sign up
    let result = sign_up(&ctx, input, metadata_config()).await.unwrap();

    // ----- Verify response
    assert_eq!(result.user.email, TEST_EMAIL);
}

#[tokio::test]
async fn sign_up_ignores_path_and_query_in_request_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let mut input = sign_up_input(TEST_EMAIL, TEST_PASSWORD);
    input.request_origin = "https://app.example.com/forwarded/path?source=test".to_owned();

    // ----- Sign up
    let result = sign_up(&ctx, input, metadata_config()).await.unwrap();

    // ----- Verify response
    assert_eq!(result.user.email, TEST_EMAIL);
}

#[tokio::test]
async fn sign_up_rejects_disallowed_callback_url_before_creating_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let mut input = sign_up_input(TEST_EMAIL, TEST_PASSWORD);
    input.callback_url = Some("https://untrusted.example.net/verified".to_owned());

    // ----- Sign up
    let result = sign_up(&ctx, input, metadata_config()).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
    assert!(
        ctx.store()
            .find_user_by_email(TEST_EMAIL)
            .await
            .unwrap()
            .is_none()
    );
}

// -------------------- Sign in --------------------

#[tokio::test]
async fn sign_in_with_valid_credentials_creates_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.user.email, "test@example.com");

    // ----- Verify session creation
    let session = ctx
        .store()
        .find_session_by_token(&result.token)
        .await
        .unwrap();

    assert!(session.is_some());
}

#[tokio::test]
async fn sign_in_normalizes_email() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("  TEST@EXAMPLE.COM  ", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.user.email, "test@example.com");
}

#[tokio::test]
async fn sign_in_rejects_unknown_email() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("unknown@example.com", "password123"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn sign_in_rejects_incorrect_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "incorrect-password"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

#[tokio::test]
async fn sign_in_rejects_invalid_email() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("invalid-email", "password123"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidEmail)));
}

#[tokio::test]
async fn sign_in_rejects_invalid_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "short"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

#[tokio::test]
async fn sign_in_rejects_when_authentication_is_disabled() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.authentication.email_and_password.enabled = false;

    let ctx = create_context_with(create_database().await, config).await;

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
}

// ----- Email Verification

#[tokio::test]
async fn sign_in_rejects_unverified_email_when_verification_is_required() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config
        .authentication
        .email_and_password
        .require_email_verification = true;
    config.authentication.email_verification.enabled = true;
    config.authentication.email_verification.send_on_sign_up = false;
    config.authentication.email_verification.send_on_sign_in = false;

    let ctx = create_context_with(create_database().await, config).await;

    sign_up(
        &ctx,
        sign_up_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "password123"),
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::EmailNotVerified)));
}

// ----- Request Origin

#[tokio::test]
async fn sign_in_rejects_untrusted_callback_url_variants() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let invalid_callbacks = [
        "https://untrusted.example.net/continue",
        "http://app.example.com/continue",
        "https://user:password@app.example.com/continue",
        "https://app.example.com:8443/continue",
        "javascript:alert(1)",
        "http://[invalid",
    ];

    // ----- Validate callback variants
    for callback_url in invalid_callbacks {
        let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
        input.callback_url = Some(callback_url.to_owned());

        let result = sign_in_email(&ctx, input, metadata_config()).await;

        assert!(
            matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)),
            "callback URL should be rejected: {callback_url}"
        );
    }
}

#[tokio::test]
async fn sign_in_uses_canonical_origin_when_base_url_is_link() {
    init_tracing();

    // ----- Setup
    let config = AuthrConfig::new("Authr Tests", AUTH_ORIGIN, crate::common::SECRET);
    let ctx = create_context_with(create_database().await, config).await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.request_origin = REQUEST_ORIGIN.to_owned();
    input.callback_url = Some("/continue".to_owned());

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await.unwrap();

    // ----- Verify callback URL
    assert_eq!(
        result.callback_url.as_deref(),
        Some("https://auth.example.com/continue")
    );
}

// ----- Callback Url

#[tokio::test]
async fn sign_in_resolves_relative_callback_and_preserves_query_and_fragment() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.callback_url = Some("/settings/security?tab=sessions#active".to_owned());

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await.unwrap();

    // ----- Verify callback URL
    assert_eq!(
        result.callback_url.as_deref(),
        Some("https://app.example.com/settings/security?tab=sessions#active")
    );
}

#[tokio::test]
async fn sign_in_accepts_callback_on_another_allowed_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.callback_url = Some("https://auth.example.com/continue?source=oauth".to_owned());

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await.unwrap();

    // ----- Verify callback URL
    assert_eq!(
        result.callback_url.as_deref(),
        Some("https://auth.example.com/continue?source=oauth")
    );
}

#[tokio::test]
async fn sign_in_omits_callback_when_not_provided() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input(TEST_EMAIL, TEST_PASSWORD),
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify callback URL
    assert!(result.callback_url.is_none());
}

#[tokio::test]
async fn sign_in_resolves_relative_callback_against_fallback_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.request_origin = "https://untrusted.example.net".to_owned();
    input.callback_url = Some("/continue".to_owned());

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await.unwrap();

    // ----- Verify callback URL
    assert_eq!(
        result.callback_url.as_deref(),
        Some("https://auth.example.com/continue")
    );
}

#[tokio::test]
async fn sign_in_rejects_disallowed_callback_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.callback_url = Some("https://untrusted.example.net/continue".to_owned());

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

#[tokio::test]
async fn sign_in_rejects_unsupported_callback_scheme() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.callback_url = Some("javascript:alert(1)".to_owned());

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

#[tokio::test]
async fn sign_in_rejects_malformed_callback_url() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.callback_url = Some("http://[invalid".to_owned());

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

#[tokio::test]
async fn sign_in_rejects_malformed_request_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let mut input = sign_in_input(TEST_EMAIL, TEST_PASSWORD);
    input.request_origin = "not a URL".to_owned();

    // ----- Sign in
    let result = sign_in_email(&ctx, input, metadata_config()).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

// -------------------- Sign out --------------------

#[tokio::test]
async fn sign_out_consumes_session_without_provider_logout() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = Account::new_social(
        user.id,
        "test".to_owned(),
        "provider-user-123".to_owned(),
        Some(ACCESS_TOKEN.to_owned()),
        None,
        None,
        None,
        Some("profile email".to_owned()),
        None,
    );

    ctx.store().create_account(account).await.unwrap();

    // ----- Sign out
    let result = sign_out(
        &ctx,
        SignOutInput {
            session_token: Some(session.token.clone()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.provider_logout_url.is_none());

    // ----- Verify session consumption
    let session = ctx
        .store()
        .find_session_by_token(&session.token)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[tokio::test]
async fn sign_out_without_session_token_returns_no_provider_logout_url() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign out
    let result = sign_out(&ctx, SignOutInput::default()).await.unwrap();

    // ----- Verify response
    assert!(result.provider_logout_url.is_none());
}

#[tokio::test]
async fn sign_out_with_unknown_session_token_returns_no_provider_logout_url() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Sign out
    let result = sign_out(
        &ctx,
        SignOutInput {
            session_token: Some("unknown-session-token".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.provider_logout_url.is_none());
}

#[tokio::test]
async fn sign_out_consumes_session_when_provider_does_not_support_logout() {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::without_end_session_endpoint().await;
    let ctx = oidc.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = Account::new_social(
        user.id,
        "test-oidc".to_owned(),
        "provider-user-123".to_owned(),
        None,
        None,
        None,
        None,
        Some("openid email profile".to_owned()),
        None,
    );

    ctx.store().create_account(account).await.unwrap();

    // ----- Sign out
    let result = sign_out(
        &ctx,
        SignOutInput {
            session_token: Some(session.token.clone()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.provider_logout_url.is_none());

    // ----- Verify discovery
    oidc.assert_discovery_requested().await;

    // ----- Verify session consumption
    let session = ctx
        .store()
        .find_session_by_token(&session.token)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[tokio::test]
async fn sign_out_generates_oidc_provider_logout_url() {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::new().await;
    let ctx = oidc.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = Account::new_social(
        user.id,
        "test-oidc".to_owned(),
        "provider-user-123".to_owned(),
        None,
        None,
        None,
        None,
        Some("openid email profile".to_owned()),
        None,
    );

    ctx.store().create_account(account).await.unwrap();

    let redirect_uri = Url::parse("https://app.example.com/logout").unwrap();

    // ----- Sign out
    let result = sign_out(
        &ctx,
        SignOutInput {
            session_token: Some(session.token.clone()),
            callback_url: Some(redirect_uri.to_string()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            state: Some("logout-state".to_owned()),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    let logout_url = result.provider_logout_url.unwrap();

    assert_eq!(logout_url.origin().ascii_serialization(), oidc.url());
    assert_eq!(logout_url.path(), "/logout");

    // ----- Verify logout URL parameters
    let query_value = |name: &str| {
        logout_url
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };

    assert_eq!(query_value("client_id"), Some("test-client-id".to_owned()));
    assert_eq!(
        query_value("post_logout_redirect_uri"),
        Some("https://app.example.com/logout".to_owned())
    );
    assert_eq!(query_value("state"), Some("logout-state".to_owned()));

    // ----- Verify discovery
    oidc.assert_discovery_requested().await;

    // ----- Verify session consumption
    let session = ctx
        .store()
        .find_session_by_token(&session.token)
        .await
        .unwrap();

    assert!(session.is_none());
}

// ----- Callback Url

#[tokio::test]
async fn sign_out_rejects_disallowed_callback_url_without_consuming_session() {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::new().await;
    let ctx = oidc.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    ctx.store()
        .create_account(Account::new_social(
            user.id,
            "test-oidc".to_owned(),
            "provider-user-123".to_owned(),
            None,
            None,
            None,
            None,
            Some("openid email profile".to_owned()),
            None,
        ))
        .await
        .unwrap();

    // ----- Sign out
    let result = sign_out(
        &ctx,
        SignOutInput {
            session_token: Some(session.token.clone()),
            callback_url: Some("https://untrusted.example.net/logout".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            state: Some("logout-state".to_owned()),
        },
    )
    .await;

    // ----- Verify rejection
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));

    // ----- Verify session was not consumed
    let stored_session = ctx
        .store()
        .find_session_by_token(&session.token)
        .await
        .unwrap();

    assert!(stored_session.is_some());
}
