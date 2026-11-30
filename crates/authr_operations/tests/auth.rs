use authr_common::types::Account;
use authr_core::{config::AuthrConfig, context::AuthrContext, error::AuthrCoreError};
use authr_database::redb::RedbDatabase;
use authr_operations::auth::{
    SignOutInput,
    email::{sign_in_email, sign_up},
    sign_out,
};

mod common;
use common::{create_context, create_context_with};
use url::Url;

use crate::common::{
    REQUEST_ORIGIN, create_database,
    log::init_tracing,
    metadata_config,
    oauth::{ACCESS_TOKEN, MockOAuth},
    oidc::MockOidc,
    sign_in_input, sign_up_input,
};

// -------------------- Helpers --------------------

async fn create_sign_out_session(
    ctx: &AuthrContext<RedbDatabase>,
    email: &str,
) -> (uuid::Uuid, String) {
    let result = sign_up(
        ctx,
        sign_up_input(email, "password123"),
        metadata_config(),
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    let session = result.session.unwrap();

    (result.user.id, session.token)
}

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
        REQUEST_ORIGIN,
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
    let result = sign_up(&ctx, input, metadata_config(), REQUEST_ORIGIN)
        .await
        .unwrap();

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
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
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
    let result = sign_up(&ctx, input, metadata_config(), REQUEST_ORIGIN).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidName)));
}

#[tokio::test]
async fn sign_up_rejects_existing_email() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let input = sign_up_input("test@example.com", "password123");

    sign_up(&ctx, input.clone(), metadata_config(), REQUEST_ORIGIN)
        .await
        .unwrap();

    // ----- Sign up again
    let result = sign_up(&ctx, input, metadata_config(), REQUEST_ORIGIN).await;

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
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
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
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "password123"),
        metadata_config(),
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("  TEST@EXAMPLE.COM  ", "password123"),
        metadata_config(),
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "incorrect-password"),
        metadata_config(),
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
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
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
}

// -------------------- Sign out --------------------

#[tokio::test]
async fn sign_out_consumes_session_without_provider_logout() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;
    let (user_id, session_token) = create_sign_out_session(&ctx, "user@example.com").await;

    let account = Account::new_social(
        user_id,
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
            session_token: Some(session_token.clone()),
            ..Default::default()
        },
    )
    .await;

    // ----- Verify response
    assert!(result.provider_logout_url.is_none());

    // ----- Verify session consumption
    let session = ctx
        .store()
        .find_session_by_token(&session_token)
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
    let result = sign_out(&ctx, SignOutInput::default()).await;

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
            ..Default::default()
        },
    )
    .await;

    // ----- Verify response
    assert!(result.provider_logout_url.is_none());
}

#[tokio::test]
async fn sign_out_consumes_session_when_provider_does_not_support_logout() {
    init_tracing();

    // ----- Setup
    let oidc = MockOidc::without_end_session_endpoint().await;
    let ctx = oidc.create_context().await;
    let (user_id, session_token) = create_sign_out_session(&ctx, "user@example.com").await;

    let account = Account::new_social(
        user_id,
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
            session_token: Some(session_token.clone()),
            ..Default::default()
        },
    )
    .await;

    // ----- Verify response
    assert!(result.provider_logout_url.is_none());

    // ----- Verify discovery
    oidc.assert_discovery_requested().await;

    // ----- Verify session consumption
    let session = ctx
        .store()
        .find_session_by_token(&session_token)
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
    let (user_id, session_token) = create_sign_out_session(&ctx, "user@example.com").await;

    let account = Account::new_social(
        user_id,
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
            session_token: Some(session_token.clone()),
            post_logout_redirect_uri: Some(redirect_uri),
            state: Some("logout-state".to_owned()),
        },
    )
    .await;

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
        .find_session_by_token(&session_token)
        .await
        .unwrap();

    assert!(session.is_none());
}

// -------------------- Email verification --------------------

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
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.token.is_none());
    assert!(result.session.is_none());
}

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
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    // ----- Sign in
    let result = sign_in_email(
        &ctx,
        sign_in_input("test@example.com", "password123"),
        metadata_config(),
        REQUEST_ORIGIN,
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::EmailNotVerified)));
}
