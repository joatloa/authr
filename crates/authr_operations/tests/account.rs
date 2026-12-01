use chrono::{Duration, Utc};

use uuid::Uuid;

use authr_common::types::Verification;
use authr_core::{config::AuthrConfig, error::AuthrCoreError};
use authr_oauth::SocialProviders;
use authr_operations::{
    account::{
        AccountInfoInput, CallbackLinkSocialAccountResult, GetAccessTokenInput,
        LinkSocialAccountInput, ListAccountsInput, RefreshTokenInput, UnlinkAccountInput,
        account_info, callback_link_social_account, get_access_token, link_social_account,
        list_accounts, refresh_token, unlink_account,
    },
    auth::oauth::VERIFICATION_PREFIX_OAUTH,
};

mod common;
use crate::common::{
    REQUEST_ORIGIN, TEST_EMAIL, callback_link_input as callback_input, create_context,
    create_context_with, create_database, create_social_account, create_user_with_credential,
    create_user_without_credential,
    log::init_tracing,
    oauth::{ACCESS_TOKEN, MockOAuth},
};

// -------------------- List accounts --------------------

#[tokio::test]
async fn list_accounts_returns_empty_list_when_user_has_no_accounts() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;

    // ----- List accounts
    let result = list_accounts(&ctx, ListAccountsInput { user_id: user.id })
        .await
        .unwrap();

    // ----- Verify response
    assert!(result.accounts.is_empty());
}

#[tokio::test]
async fn list_accounts_returns_user_accounts() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;

    create_social_account(
        &ctx,
        user.id,
        "provider-account-1",
        Some("access-token-1"),
        Some("refresh-token-1"),
        None,
    )
    .await;

    create_social_account(
        &ctx,
        user.id,
        "provider-account-2",
        Some("access-token-2"),
        None,
        None,
    )
    .await;

    // ----- List accounts
    let result = list_accounts(&ctx, ListAccountsInput { user_id: user.id })
        .await
        .unwrap();

    // ----- Verify response
    assert_eq!(result.accounts.len(), 2);
    assert!(
        result
            .accounts
            .iter()
            .all(|account| account.user_id == user.id)
    );
    assert!(
        result
            .accounts
            .iter()
            .all(|account| account.provider_id == "test")
    );
    assert!(
        result
            .accounts
            .iter()
            .all(|account| account.scopes == Some(vec!["profile".to_owned(), "email".to_owned()]))
    );
}

#[tokio::test]
async fn list_accounts_does_not_return_other_users_accounts() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;
    create_user_with_credential(&ctx, "other@example.com", false).await;

    // ----- List accounts
    let result = list_accounts(&ctx, ListAccountsInput { user_id: user.id })
        .await
        .unwrap();

    // ----- Verify response
    assert!(result.accounts.is_empty());
}

// -------------------- Account info --------------------

#[tokio::test]
async fn account_info_returns_provider_user_info() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some(ACCESS_TOKEN),
        None,
        None,
    )
    .await;

    // ----- Get account info
    let result = account_info(
        &ctx,
        AccountInfoInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.id, "provider-user-123");
    assert_eq!(result.name.as_deref(), Some("Test User"));
    assert_eq!(result.email.as_deref(), Some(TEST_EMAIL));
    assert!(result.email_verified);

    // ----- Verify provider request
    oauth.assert_user_info_requested().await;
}

#[tokio::test]
async fn account_info_rejects_account_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (_, _, other_account) = create_user_with_credential(&ctx, "other@example.com", false).await;

    // ----- Get account info
    let result = account_info(
        &ctx,
        AccountInfoInput {
            user_id: user.id,
            account_id: other_account.id.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::AccountNotFound)));
}

#[tokio::test]
async fn account_info_rejects_account_without_access_token() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(&ctx, user.id, "provider-account", None, None, None).await;

    // ----- Get account info
    let result = account_info(
        &ctx,
        AccountInfoInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidProviderIdentity)
    ));
}

// -------------------- Get access token --------------------

#[tokio::test]
async fn get_access_token_returns_stored_credentials() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("stored-access-token"),
        Some("stored-refresh-token"),
        None,
    )
    .await;

    // ----- Get access token
    let result = get_access_token(
        &ctx,
        GetAccessTokenInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.access_token.as_deref(), Some("stored-access-token"));
    assert_eq!(result.id_token, None);
    assert_eq!(
        result.scopes,
        Some(vec!["profile".to_owned(), "email".to_owned()])
    );
}

#[tokio::test]
async fn get_access_token_rejects_account_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (other_user, _, _) = create_user_with_credential(&ctx, "other@example.com", false).await;

    let account = create_social_account(
        &ctx,
        other_user.id,
        "provider-account",
        Some("stored-access-token"),
        None,
        None,
    )
    .await;

    // ----- Get access token
    let result = get_access_token(
        &ctx,
        GetAccessTokenInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::AccountNotFound)));
}

#[tokio::test]
async fn get_access_token_refreshes_expired_credentials() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("old-access-token"),
        Some("old-refresh-token"),
        Some(Utc::now() - Duration::minutes(1)),
    )
    .await;

    // ----- Get access token
    let result = get_access_token(
        &ctx,
        GetAccessTokenInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.access_token.as_deref(), Some(ACCESS_TOKEN));
    assert!(result.access_token_expires_at.unwrap() > Utc::now());

    // ----- Verify token refresh
    oauth.assert_token_requested().await;
}

// -------------------- Refresh token --------------------

#[tokio::test]
async fn refresh_token_updates_and_persists_credentials() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("old-access-token"),
        Some("old-refresh-token"),
        None,
    )
    .await;

    // ----- Refresh token
    let result = refresh_token(
        &ctx,
        RefreshTokenInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.access_token, ACCESS_TOKEN);
    assert_eq!(result.refresh_token.as_deref(), Some("test-refresh-token"));
    assert!(result.access_token_expires_at.unwrap() > Utc::now());
    assert_eq!(
        result.scopes,
        Some(vec!["profile".to_owned(), "email".to_owned()])
    );

    // ----- Verify token refresh
    oauth.assert_token_requested().await;

    // ----- Verify persistence
    let stored = ctx
        .store()
        .find_account_by_id(&account.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored.access_token.as_deref(), Some(ACCESS_TOKEN));
    assert_eq!(stored.refresh_token.as_deref(), Some("test-refresh-token"));
}

#[tokio::test]
async fn refresh_token_rejects_account_without_refresh_token() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("stored-access-token"),
        None,
        None,
    )
    .await;

    // ----- Refresh token
    let result = refresh_token(
        &ctx,
        RefreshTokenInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::RefreshTokenMissing)));
}

// -------------------- Link social account --------------------

#[tokio::test]
async fn link_social_account_creates_authorization_url_and_transaction() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify authorization URL
    assert_eq!(
        result.authorization_url.origin().ascii_serialization(),
        oauth.url()
    );
    let query: std::collections::HashMap<String, String> = result
        .authorization_url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    assert_eq!(
        query.get("redirect_uri").unwrap(),
        "https://app.example.com/api/auth/callback/test"
    );
    assert_eq!(query.get("state").unwrap(), &result.state);

    // ----- Verify transaction creation
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_OAUTH}{}", result.state))
        .await
        .unwrap();

    assert!(verification.is_some());
}

#[tokio::test]
async fn link_social_account_rejects_invalid_session() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: Uuid::new_v4(),
            provider_id: "test".to_owned(),
            callback_url: None,
            request_origin: "https://auth.example.com".to_owned(),
            scopes: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::AccountLinkSessionInvalid)
    ));
}

#[tokio::test]
async fn link_social_account_rejects_when_linking_is_disabled() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;

    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.social_providers = SocialProviders::new([oauth.provider()]);
    config.security.account.linking_enabled = false;

    let ctx = create_context_with(create_database().await, config).await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: None,
            request_origin: "https://auth.example.com".to_owned(),
            scopes: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
}

#[tokio::test]
async fn link_social_account_resolves_relative_callback_url() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Start linking
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("/settings/accounts?tab=linked#provider".to_owned()),
            request_origin: "https://app.example.com".to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify transaction
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_OAUTH}{}", result.state))
        .await
        .unwrap()
        .unwrap();

    let transaction: authr_oauth::OAuthTransaction =
        serde_json::from_str(&verification.value).unwrap();

    assert_eq!(
        transaction.callback_url.as_deref(),
        Some("https://app.example.com/settings/accounts?tab=linked#provider")
    );
}

#[tokio::test]
async fn link_social_account_rejects_disallowed_callback_url() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Start linking
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://untrusted.example.net/settings".to_owned()),
            request_origin: "https://app.example.com".to_owned(),
            scopes: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

#[tokio::test]
async fn link_social_account_rejects_malformed_request_origin() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Start linking
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: None,
            request_origin: "not a URL".to_owned(),
            scopes: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidRequestOrigin)));
}

// -------------------- Account-link callback --------------------

#[tokio::test]
async fn callback_link_social_account_creates_account() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(link_result.state, Some(link_result.browser_binding_token)),
    )
    .await
    .unwrap();

    // ----- Verify response
    let CallbackLinkSocialAccountResult::Linked {
        account,
        callback_url,
    } = result
    else {
        panic!("expected account to be linked");
    };

    assert_eq!(account.user_id, user.id);
    assert_eq!(account.provider_id, "test");
    assert_eq!(account.account_id, "provider-user-123");
    assert_eq!(
        callback_url.as_deref(),
        Some("https://app.example.com/settings/accounts")
    );

    // ----- Verify provider requests
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;

    // ----- Verify persistence
    let stored = ctx
        .store()
        .find_account_by_provider("test", "provider-user-123")
        .await
        .unwrap();

    assert!(stored.is_some());
}

#[tokio::test]
async fn callback_link_social_account_rejects_missing_browser_binding() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Handle callback
    let result =
        callback_link_social_account(&ctx, callback_input(link_result.state.clone(), None)).await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidAccountLinkTransaction)
    ));

    // ----- Verify transaction was not consumed
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!(
            "{VERIFICATION_PREFIX_OAUTH}{}",
            link_result.state
        ))
        .await
        .unwrap();

    assert!(verification.is_some());
}

#[tokio::test]
async fn callback_link_social_account_rejects_invalid_browser_binding() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(
            link_result.state.clone(),
            Some("wrong-browser-token".to_owned()),
        ),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidAccountLinkTransaction)
    ));

    // ----- Verify transaction was not consumed
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!(
            "{VERIFICATION_PREFIX_OAUTH}{}",
            link_result.state
        ))
        .await
        .unwrap();

    assert!(verification.is_some());
}

#[tokio::test]
async fn callback_link_social_account_rejects_provider_mismatch() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    let mut input = callback_input(link_result.state, Some(link_result.browser_binding_token));
    input.provider_id = "another-provider".to_owned();

    // ----- Handle callback
    let result = callback_link_social_account(&ctx, input).await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidAccountLinkTransaction)
    ));
}

#[tokio::test]
async fn callback_link_social_account_rejects_email_mismatch() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) =
        create_user_with_credential(&ctx, "different@example.com", false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(link_result.state, Some(link_result.browser_binding_token)),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::AccountEmailMismatch)));
}

#[tokio::test]
async fn callback_link_social_account_rejects_account_linked_to_another_user() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (other_user, _, _) = create_user_with_credential(&ctx, "other@example.com", false).await;

    create_social_account(&ctx, other_user.id, "provider-user-123", None, None, None).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(link_result.state, Some(link_result.browser_binding_token)),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::AccountAlreadyLinked)));
}

#[tokio::test]
async fn callback_link_social_account_returns_provider_error() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    let mut input = callback_input(link_result.state, Some(link_result.browser_binding_token));
    input.code = None;
    input.error = Some("access_denied".to_owned());
    input.error_description = Some("User cancelled authorization".to_owned());

    // ----- Handle callback
    let result = callback_link_social_account(&ctx, input).await.unwrap();

    // ----- Verify response
    assert!(matches!(
        result,
        CallbackLinkSocialAccountResult::ProviderError {
            error,
            description: Some(description),
            ..
        } if error == "access_denied"
            && description == "User cancelled authorization"
    ));
}

#[tokio::test]
async fn callback_link_rejects_malformed_request_origin_without_consuming_transaction() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", link_result.state);

    let mut input = callback_input(link_result.state, Some(link_result.browser_binding_token));
    input.request_origin = "not a URL".to_owned();

    // ----- Process callback
    let result = callback_link_social_account(&ctx, input).await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidRequestOrigin)));

    // ----- Verify transaction remains available
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn callback_link_rejects_missing_authorization_code_after_consuming_transaction() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", link_result.state);

    let mut input = callback_input(link_result.state, Some(link_result.browser_binding_token));
    input.code = None;

    // ----- Process callback
    let result = callback_link_social_account(&ctx, input).await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidAccountLinkTransaction)
    ));

    // ----- Verify transaction consumption
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn callback_link_rejects_expired_transaction_without_consuming_it() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Link account
    let link_result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{}", link_result.state);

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
    let result = callback_link_social_account(
        &ctx,
        callback_input(link_result.state, Some(link_result.browser_binding_token)),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::AccountLinkTransactionExpired)
    ));

    // ----- Verify expired transaction remains available
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn callback_link_succeeds_without_application_callback_url() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Start linking
    let link = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id: user.id,
            session_id: session.id,
            provider_id: "test".to_owned(),
            callback_url: None,
            request_origin: "https://auth.example.com".to_owned(),
            scopes: None,
        },
    )
    .await
    .unwrap();

    // ----- Complete linking
    let result = callback_link_social_account(
        &ctx,
        callback_input(link.state, Some(link.browser_binding_token)),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(
        result,
        CallbackLinkSocialAccountResult::Linked {
            callback_url: None,
            ..
        }
    ));
}

// -------------------- Unlink account --------------------

#[tokio::test]
async fn unlink_account_removes_account_when_user_has_multiple_accounts() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;

    let first = create_social_account(&ctx, user.id, "provider-account-1", None, None, None).await;

    create_social_account(&ctx, user.id, "provider-account-2", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id: user.id,
            account_id: first.id.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.success);

    // ----- Verify persistence
    let accounts = ctx
        .store()
        .find_accounts_by_user_id(&user.id.to_string())
        .await
        .unwrap();

    assert_eq!(accounts.len(), 1);
    assert_ne!(accounts[0].id, first.id);
}

#[tokio::test]
async fn unlink_account_rejects_removing_last_account_by_default() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(&ctx, user.id, "provider-account", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::CannotUnlinkLastAccount)
    ));
}

#[tokio::test]
async fn unlink_account_allows_removing_last_account_when_configured() {
    init_tracing();

    // ----- Setup
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );
    config.security.account.allow_unlinking_all = true;

    let ctx = create_context_with(create_database().await, config).await;

    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;

    let account = create_social_account(&ctx, user.id, "provider-account", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.success);

    // ----- Verify persistence
    let accounts = ctx
        .store()
        .find_accounts_by_user_id(&user.id.to_string())
        .await
        .unwrap();

    assert!(accounts.is_empty());
}

#[tokio::test]
async fn unlink_account_rejects_account_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;
    let (other_user, _, _) = create_user_with_credential(&ctx, "other@example.com", false).await;

    let account =
        create_social_account(&ctx, other_user.id, "provider-account", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id: user.id,
            account_id: account.id.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::AccountNotFound)));
}
