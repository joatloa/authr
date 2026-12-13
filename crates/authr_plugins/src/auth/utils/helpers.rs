use authr_core::AuthrPool;
use chrono::{DateTime, Duration, Utc};

use authr_oauth::TokenResponse;

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, error::ServerError,
    types::Account,
};
// -------------------- Accounts --------------------

/// A refresh is needed when the account has a refresh token and either:
/// - The access token has no recorded expiration time.
/// - The access token expires within the next five seconds.
pub fn needs_token_refresh(account: &Account) -> bool {
    account.refresh_token.is_some()
        && account
            .access_token_expires_at
            .is_none_or(|expires_at| expires_at <= Utc::now() + Duration::seconds(5))
}

/// Updates the stored tokens and metadata for an account.
///
/// The account's `updated_at` timestamp is refreshed regardless of which
/// fields are changed.
pub fn update_account_tokens(
    account: &mut Account,
    access_token: Option<String>,
    refresh_token: Option<String>,
    access_token_expires_at: Option<DateTime<Utc>>,
    refresh_token_expires_at: Option<DateTime<Utc>>,
    scope: Option<String>,
    id_token: Option<String>,
) {
    if let Some(access_token) = access_token {
        account.access_token = Some(access_token);
    }

    if let Some(refresh_token) = refresh_token {
        account.refresh_token = Some(refresh_token);
    }

    if let Some(expires_at) = access_token_expires_at {
        account.access_token_expires_at = Some(expires_at);
    }

    if let Some(expires_at) = refresh_token_expires_at {
        account.refresh_token_expires_at = Some(expires_at);
    }

    if let Some(scope) = scope {
        account.scope = Some(scope);
    }

    if let Some(id_token) = id_token {
        account.id_token = Some(id_token);
    }

    account.updated_at = Utc::now();
}

// -------------------- Scope Helpers --------------------

/// Parses a whitespace-separated scope string into individual scopes.
///
/// Empty or whitespace-only strings produce an empty vector.
pub fn parse_scopes(scopes: &str) -> Vec<String> {
    scopes.split_whitespace().map(str::to_owned).collect()
}

/// Serializes scopes into a whitespace-separated string.
///
/// Returns `None` when the supplied collection is empty.
pub fn serialize_scopes(scopes: &[String]) -> Option<String> {
    if scopes.is_empty() {
        None
    } else {
        Some(scopes.join(" "))
    }
}

// -------------------- Token Refresh --------------------

/// Refreshes an account's OAuth access token and persists the updated account.
///
/// When `force` is `false`, the token is refreshed only when its recorded
/// expiration time is within five seconds. When `force` is `true`, a refresh
/// is attempted regardless of the recorded expiration time.
pub async fn refresh_account<P>(
    store: &AuthrPool<P>,
    plugin_ctx: &AuthPluginContext,
    account: &mut Account,
    force: bool,
) -> Result<(), ServerError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let now = Utc::now();

    let should_refresh = force
        || account
            .access_token_expires_at
            .is_some_and(|expires_at| expires_at <= now + Duration::seconds(5));

    if !should_refresh {
        return Ok(());
    }

    let refresh_token = account
        .refresh_token
        .as_deref()
        .ok_or(ServerError::RefreshTokenMissing)?;

    let oauth = plugin_ctx
        .oauth2_client(&account.provider_id)
        .ok_or(ServerError::ProviderClientMissing)?;

    let response = oauth
        .refresh_token(refresh_token)
        .await
        .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

    account.access_token = Some(response.access_token().secret().to_owned());

    // ----- Update rotated tokens
    // Some providers rotate refresh tokens; others omit them.
    if let Some(refresh_token) = response.refresh_token() {
        account.refresh_token = Some(refresh_token.secret().to_owned());
    }

    // ----- Update token expiration
    if let Some(expires_in) = response.expires_in() {
        account.access_token_expires_at =
            Some(now + Duration::seconds(expires_in.as_secs() as i64));
    }

    // ----- Update scopes
    // Preserve existing scopes when the provider omits them.
    if let Some(scopes) = response.scopes() {
        let scopes = scopes
            .iter()
            .map(|scope| scope.as_str().to_owned())
            .collect::<Vec<_>>();

        account.scope = serialize_scopes(&scopes);
    }

    // BasicTokenResponse does not expose a generic ID token.
    // Preserve the stored ID token and refresh-token expiration.
    account.updated_at = now;

    // ----- Persist updated account
    store.update_account(account.clone()).await?;

    Ok(())
}
