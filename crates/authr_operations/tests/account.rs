use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

use authr_common::types::Account;
use authr_core::{config::AuthrConfig, context::AuthrContext, error::AuthrCoreError};
use authr_database::redb::RedbDatabase;
use authr_oauth::SocialProviders;
use authr_operations::{
    account::{
        AccountInfoInput, CallbackLinkSocialAccountInput, CallbackLinkSocialAccountResult,
        GetAccessTokenInput, LinkSocialAccountInput, ListAccountsInput, RefreshTokenInput,
        UnlinkAccountInput, account_info, callback_link_social_account, get_access_token,
        link_social_account, list_accounts, refresh_token, unlink_account,
    },
    auth::email::sign_up,
};

mod common;
use common::{
    create_context, create_context_with,
    oauth::{ACCESS_TOKEN, MockOAuth},
};

use crate::common::{
    REQUEST_ORIGIN, TEST_PASSWORD, create_database, log::init_tracing, metadata_config,
    sign_up_input,
};

// -------------------- Constants --------------------

const REDIRECT_URI: &str = "https://auth.example.com/api/auth/callback/test";

// -------------------- Helpers --------------------

async fn remove_credential_account(ctx: &AuthrContext<RedbDatabase>, user_id: Uuid) {
    let account = ctx
        .store()
        .find_account_by_provider("credential", &user_id.to_string())
        .await
        .unwrap()
        .unwrap();

    ctx.store()
        .delete_account_by_id(&account.id.to_string())
        .await
        .unwrap();
}

async fn create_user(ctx: &AuthrContext<RedbDatabase>, email: &str) -> (Uuid, Uuid) {
    let result = sign_up(
        ctx,
        sign_up_input(email, TEST_PASSWORD),
        metadata_config(),
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    let user_id = result.user.id;
    let session_id = result.session.unwrap().id;

    (user_id, session_id)
}

fn social_account(
    user_id: Uuid,
    account_id: &str,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
    expires_at: Option<chrono::DateTime<Utc>>,
) -> Account {
    Account::new_social(
        user_id,
        "test".to_owned(),
        account_id.to_owned(),
        access_token.map(str::to_owned),
        refresh_token.map(str::to_owned),
        expires_at,
        None,
        Some("profile email".to_owned()),
        None,
    )
}

async fn create_social_account(
    ctx: &AuthrContext<RedbDatabase>,
    user_id: Uuid,
    account_id: &str,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
    expires_at: Option<chrono::DateTime<Utc>>,
) -> Account {
    ctx.store()
        .create_account(social_account(
            user_id,
            account_id,
            access_token,
            refresh_token,
            expires_at,
        ))
        .await
        .unwrap()
}

async fn start_link(
    ctx: &AuthrContext<RedbDatabase>,
    user_id: Uuid,
    session_id: Uuid,
) -> authr_operations::account::LinkSocialAccountResult {
    link_social_account(
        ctx,
        LinkSocialAccountInput {
            user_id,
            session_id,
            provider_id: "test".to_owned(),
            redirect_uri: Url::parse(REDIRECT_URI).unwrap(),
            callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
            scopes: None,
        },
    )
    .await
    .unwrap()
}

fn callback_input(
    state: String,
    browser_binding_token: Option<String>,
) -> CallbackLinkSocialAccountInput {
    CallbackLinkSocialAccountInput {
        provider_id: "test".to_owned(),
        code: Some("test-authorization-code".to_owned()),
        error: None,
        error_description: None,
        state,
        redirect_uri: Url::parse(REDIRECT_URI).unwrap(),
        browser_binding_token,
    }
}

// -------------------- List accounts --------------------

#[tokio::test]
async fn list_accounts_returns_empty_list_when_user_has_no_accounts() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    remove_credential_account(&ctx, user_id).await;

    // ----- List accounts
    let result = list_accounts(&ctx, ListAccountsInput { user_id })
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    remove_credential_account(&ctx, user_id).await;

    create_social_account(
        &ctx,
        user_id,
        "provider-account-1",
        Some("access-token-1"),
        Some("refresh-token-1"),
        None,
    )
    .await;

    create_social_account(
        &ctx,
        user_id,
        "provider-account-2",
        Some("access-token-2"),
        None,
        None,
    )
    .await;

    // ----- List accounts
    let result = list_accounts(&ctx, ListAccountsInput { user_id })
        .await
        .unwrap();

    // ----- Verify response
    assert_eq!(result.accounts.len(), 2);
    assert!(
        result
            .accounts
            .iter()
            .all(|account| account.user_id == user_id)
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    let (other_user_id, _) = create_user(&ctx, "other@example.com").await;
    remove_credential_account(&ctx, user_id).await;

    create_social_account(&ctx, other_user_id, "other-account", None, None, None).await;

    // ----- List accounts
    let result = list_accounts(&ctx, ListAccountsInput { user_id })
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;

    let account = create_social_account(
        &ctx,
        user_id,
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
            user_id,
            account_id: account.id.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert_eq!(result.id, "provider-user-123");
    assert_eq!(result.name.as_deref(), Some("Test User"));
    assert_eq!(result.email.as_deref(), Some("user@example.com"));
    assert!(result.email_verified);

    // ----- Verify provider request
    oauth.assert_user_info_requested().await;
}

#[tokio::test]
async fn account_info_rejects_account_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    let (other_user_id, _) = create_user(&ctx, "other@example.com").await;

    let account = create_social_account(
        &ctx,
        other_user_id,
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
            user_id,
            account_id: account.id.to_string(),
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;

    let account = create_social_account(&ctx, user_id, "provider-account", None, None, None).await;

    // ----- Get account info
    let result = account_info(
        &ctx,
        AccountInfoInput {
            user_id,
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;

    let account = create_social_account(
        &ctx,
        user_id,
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
            user_id,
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    let (other_user_id, _) = create_user(&ctx, "other@example.com").await;

    let account = create_social_account(
        &ctx,
        other_user_id,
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
            user_id,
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;

    let account = create_social_account(
        &ctx,
        user_id,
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
            user_id,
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;

    let account = create_social_account(
        &ctx,
        user_id,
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
            user_id,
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;

    let account = create_social_account(
        &ctx,
        user_id,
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
            user_id,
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
    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;

    // ----- Link account
    let result = start_link(&ctx, user_id, session_id).await;

    // ----- Verify authorization URL
    assert_eq!(
        result.authorization_url.origin().ascii_serialization(),
        oauth.url()
    );
    assert_eq!(
        result
            .authorization_url
            .query_pairs()
            .find(|(key, _)| key == "state")
            .unwrap()
            .1,
        result.state
    );

    // ----- Verify transaction creation
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("oauth:{}", result.state))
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;

    // ----- Link account
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id,
            session_id: Uuid::new_v4(),
            provider_id: "test".to_owned(),
            redirect_uri: Url::parse(REDIRECT_URI).unwrap(),
            callback_url: None,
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
    config.account.linking_enabled = false;

    let ctx = create_context_with(create_database().await, config).await;
    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;

    // ----- Link account
    let result = link_social_account(
        &ctx,
        LinkSocialAccountInput {
            user_id,
            session_id,
            provider_id: "test".to_owned(),
            redirect_uri: Url::parse(REDIRECT_URI).unwrap(),
            callback_url: None,
            scopes: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::AccountLinkingDisabled)
    ));
}

// -------------------- Account-link callback --------------------

#[tokio::test]
async fn callback_link_social_account_creates_account() {
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;
    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;
    let link = start_link(&ctx, user_id, session_id).await;

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(link.state, Some(link.browser_binding_token)),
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

    assert_eq!(account.user_id, user_id);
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
    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;
    let link = start_link(&ctx, user_id, session_id).await;
    let state = link.state;

    // ----- Handle callback
    let result = callback_link_social_account(&ctx, callback_input(state.clone(), None)).await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidAccountLinkTransaction)
    ));

    // ----- Verify transaction was not consumed
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("oauth:{state}"))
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
    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;
    let link = start_link(&ctx, user_id, session_id).await;
    let state = link.state;

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(state.clone(), Some("wrong-browser-token".to_owned())),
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
        .find_verification_by_identifier(&format!("oauth:{state}"))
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
    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;
    let link = start_link(&ctx, user_id, session_id).await;

    let mut input = callback_input(link.state, Some(link.browser_binding_token));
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
    let (user_id, session_id) = create_user(&ctx, "different@example.com").await;
    let link = start_link(&ctx, user_id, session_id).await;

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(link.state, Some(link.browser_binding_token)),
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

    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;
    let (other_user_id, _) = create_user(&ctx, "other@example.com").await;

    create_social_account(&ctx, other_user_id, "provider-user-123", None, None, None).await;

    let link = start_link(&ctx, user_id, session_id).await;

    // ----- Handle callback
    let result = callback_link_social_account(
        &ctx,
        callback_input(link.state, Some(link.browser_binding_token)),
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
    let (user_id, session_id) = create_user(&ctx, "user@example.com").await;
    let link = start_link(&ctx, user_id, session_id).await;

    let mut input = callback_input(link.state, Some(link.browser_binding_token));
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

// -------------------- Unlink account --------------------

#[tokio::test]
async fn unlink_account_removes_account_when_user_has_multiple_accounts() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    remove_credential_account(&ctx, user_id).await;

    let first = create_social_account(&ctx, user_id, "provider-account-1", None, None, None).await;

    create_social_account(&ctx, user_id, "provider-account-2", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id,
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
        .find_accounts_by_user_id(&user_id.to_string())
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
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    remove_credential_account(&ctx, user_id).await;

    let account = create_social_account(&ctx, user_id, "provider-account", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id,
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
    config.account.allow_unlinking_all = true;

    let ctx = create_context_with(create_database().await, config).await;
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    remove_credential_account(&ctx, user_id).await;

    let account = create_social_account(&ctx, user_id, "provider-account", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id,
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
        .find_accounts_by_user_id(&user_id.to_string())
        .await
        .unwrap();

    assert!(accounts.is_empty());
}

#[tokio::test]
async fn unlink_account_rejects_account_owned_by_another_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user_id, _) = create_user(&ctx, "user@example.com").await;
    let (other_user_id, _) = create_user(&ctx, "other@example.com").await;

    let account =
        create_social_account(&ctx, other_user_id, "provider-account", None, None, None).await;

    // ----- Unlink account
    let result = unlink_account(
        &ctx,
        UnlinkAccountInput {
            user_id,
            account_id: account.id.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::AccountNotFound)));
}
