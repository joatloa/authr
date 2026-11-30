use chrono::Utc;
use uuid::Uuid;

use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};
use authr_oauth::ProviderUser;

use crate::{
    account::AccountSummary,
    utils::{needs_token_refresh, parse_scopes, refresh_account},
};

// -------------------- List Accounts --------------------

/// Input for listing a user's linked accounts.
#[derive(Debug, Clone)]
pub struct ListAccountsInput {
    /// ID of the user whose accounts should be listed.
    pub user_id: Uuid,
}

/// Result of listing a user's linked accounts.
#[derive(Debug, Clone)]
pub struct ListAccountsResult {
    /// Linked accounts belonging to the user.
    pub accounts: Vec<AccountSummary>,
}

/// Lists all OAuth accounts linked to a user.
///
/// Returns account summaries without exposing OAuth credentials.
///
/// # Example
///
/// ```ignore
/// let result = list_accounts(&ctx, ListAccountsInput {
///     user_id,
/// }).await?;
///
/// for account in result.accounts {
///     println!("{}: {}", account.provider_id, account.account_id);
/// }
/// ```
#[tracing::instrument(
    target = "operations::account::queries::list_accounts",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn list_accounts<D>(
    ctx: &AuthrContext<D>,
    input: ListAccountsInput,
) -> Result<ListAccountsResult, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let store = ctx.store();

    let accounts = store
        .find_accounts_by_user_id(&input.user_id.to_string())
        .await?;

    tracing::debug!(account_count = accounts.len(), "Retrieved linked accounts");

    Ok(ListAccountsResult {
        accounts: accounts.iter().map(AccountSummary::from).collect(),
    })
}

// -------------------- Account Info --------------------

/// Input for retrieving information from a linked OAuth account.
#[derive(Debug, Clone)]
pub struct AccountInfoInput {
    /// ID of the user who owns the account.
    pub user_id: Uuid,
    /// ID of the linked account.
    pub account_id: String,
}

/// Retrieves the provider's user information for a linked account.
///
/// Refreshes the access token first when necessary. Returns an error if the
/// account does not belong to the user or the provider information cannot
/// be retrieved.
///
/// # Example
///
/// ```ignore
/// let provider_user = account_info(&ctx, AccountInfoInput {
///     user_id,
///     account_id: account_id.to_owned(),
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::account::queries::account_info",
    skip_all,
    fields(
        user_id = %input.user_id,
        account_id = %input.account_id
    ),
    err
)]
pub async fn account_info<D>(
    ctx: &AuthrContext<D>,
    input: AccountInfoInput,
) -> Result<ProviderUser, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let store = ctx.store();

    // ----- Retrieve account
    let mut account = store
        .find_account_by_id(&input.account_id)
        .await?
        .filter(|account| account.user_id == input.user_id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Refresh access token if necessary
    if needs_token_refresh(&account) {
        refresh_account(ctx, &mut account, false).await?;
    }

    // ----- Retrieve provider user
    let access_token = account
        .access_token
        .as_deref()
        .ok_or(AuthrCoreError::InvalidProviderIdentity)?;

    let oauth = ctx
        .oauth2_client(&account.provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;

    let provider_user = oauth
        .get_user_info(access_token)
        .await
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

    tracing::debug!(
        user_id = %input.user_id,
        account_id = %input.account_id,
        "Retrieved provider account information"
    );

    Ok(provider_user)
}

// -------------------- Get Access Token --------------------

/// Input for retrieving the tokens associated with a linked account.
#[derive(Debug, Clone)]
pub struct GetAccessTokenInput {
    /// ID of the user who owns the account.
    pub user_id: Uuid,
    /// ID of the linked account.
    pub account_id: String,
}

/// Result containing the tokens associated with a linked account.
///
/// This type contains sensitive OAuth credentials and should not be logged.
#[derive(Clone)]
pub struct GetAccessTokenResult {
    /// Current access token, if available.
    pub access_token: Option<String>,
    /// Expiration time of the access token.
    pub access_token_expires_at: Option<chrono::DateTime<Utc>>,
    /// OpenID Connect ID token, if available.
    pub id_token: Option<String>,
    /// Granted OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

/// Retrieves the tokens associated with a linked account.
///
/// Refreshes the account's tokens first when the access token is expired
/// or approaching expiration. Returns an error if the account does not
/// belong to the user.
///
/// # Example
///
/// ```ignore
/// let tokens = get_access_token(&ctx, GetAccessTokenInput {
///     user_id,
///     account_id: account_id.to_owned(),
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::account::queries::get_access_token",
    skip_all,
    fields(
        user_id = %input.user_id,
        account_id = %input.account_id
    ),
    err
)]
pub async fn get_access_token<D>(
    ctx: &AuthrContext<D>,
    input: GetAccessTokenInput,
) -> Result<GetAccessTokenResult, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let store = ctx.store();

    // ----- Retrieve account
    let mut account = store
        .find_account_by_id(&input.account_id)
        .await?
        .filter(|account| account.user_id == input.user_id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Refresh tokens if necessary
    if needs_token_refresh(&account) {
        refresh_account(ctx, &mut account, false).await?;
    }

    // ----- Build result
    Ok(GetAccessTokenResult {
        access_token: account.access_token,
        access_token_expires_at: account.access_token_expires_at,
        id_token: account.id_token,
        scopes: account.scope.as_deref().map(parse_scopes),
    })
}

// -------------------- Refresh Token --------------------

/// Input for explicitly refreshing a linked account's tokens.
#[derive(Debug, Clone)]
pub struct RefreshTokenInput {
    /// ID of the user who owns the account.
    pub user_id: Uuid,
    /// ID of the linked account.
    pub account_id: String,
}

/// Result containing the refreshed OAuth credentials.
///
/// This type contains sensitive OAuth credentials and should not be logged.
#[derive(Clone)]
pub struct RefreshTokenResult {
    /// Refreshed access token.
    pub access_token: String,
    /// Refreshed refresh token, if returned by the provider.
    pub refresh_token: Option<String>,
    /// Expiration time of the access token.
    pub access_token_expires_at: Option<chrono::DateTime<Utc>>,
    /// Granted OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

/// Explicitly refreshes the tokens associated with a linked account.
///
/// Returns the updated access token and any refreshed credentials. Returns
/// an error if the account does not belong to the user or the provider does
/// not support token refresh.
///
/// # Example
///
/// ```ignore
/// let tokens = refresh_token(&ctx, RefreshTokenInput {
///     user_id,
///     account_id: account_id.to_owned(),
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::account::queries::refresh_token",
    skip_all,
    fields(
        user_id = %input.user_id,
        account_id = %input.account_id
    ),
    err
)]
pub async fn refresh_token<D>(
    ctx: &AuthrContext<D>,
    input: RefreshTokenInput,
) -> Result<RefreshTokenResult, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let store = ctx.store();

    // ----- Retrieve account
    let mut account = store
        .find_account_by_id(&input.account_id)
        .await?
        .filter(|account| account.user_id == input.user_id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Refresh tokens
    refresh_account(ctx, &mut account, true).await?;

    // ----- Build result
    let access_token = account
        .access_token
        .take()
        .ok_or(AuthrCoreError::InvalidProviderIdentity)?;

    tracing::info!(
        user_id = %input.user_id,
        account_id = %input.account_id,
        "OAuth account tokens refreshed successfully"
    );

    Ok(RefreshTokenResult {
        access_token,
        refresh_token: account.refresh_token,
        access_token_expires_at: account.access_token_expires_at,
        scopes: account.scope.as_deref().map(parse_scopes),
    })
}
