use std::{collections::HashSet, str::FromStr};

use authr_core::AuthrStore;
use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

use authr_oauth::{CoreIdToken, TokenResponse};

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, types::Account,
};

use super::{AuthUtilityError, serialize_scopes};

// -------------------- Provider Logout --------------------

/// Creates a logout URL for one of the user's linked OIDC providers.
///
/// Linked accounts are considered in descending order of their update time.
/// Each provider is attempted at most once.
///
/// Returns `None` when no linked provider supports RP-initiated logout,
/// when no provider can generate a logout URL, or when linked accounts
/// cannot be retrieved.
pub async fn create_provider_logout_url<P>(
    store: &AuthrStore<P>,
    plugin_ctx: &AuthPluginContext,
    user_id: Uuid,
    post_logout_redirect_uri: Option<&Url>,
    state: Option<&str>,
) -> Option<Url>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    let accounts = match store.find_accounts_by_user_id(&user_id.to_string()).await {
        Ok(accounts) => accounts,
        Err(error) => {
            tracing::error!(
                error = %error,
                user_id = %user_id,
                "Failed to retrieve linked accounts for provider logout"
            );

            return None;
        }
    };

    tracing::debug!(
        account_count = accounts.len(),
        "Retrieved linked accounts for provider logout"
    );

    let mut accounts: Vec<_> = accounts
        .into_iter()
        .filter(|account| plugin_ctx.oidc_client(&account.provider_id).is_some())
        .collect();

    accounts.sort_by_key(|account| std::cmp::Reverse(account.updated_at));

    let mut attempted_providers = HashSet::new();

    for account in accounts {
        if !attempted_providers.insert(account.provider_id.clone()) {
            continue;
        }

        let Some(oidc_client) = plugin_ctx.oidc_client(&account.provider_id) else {
            continue;
        };

        tracing::debug!(
            provider = %account.provider_id,
            "Attempting provider logout URL generation"
        );

        let id_token_hint =
            account
                .id_token
                .as_deref()
                .and_then(|token| match CoreIdToken::from_str(token) {
                    Ok(token) => Some(token),
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            provider = %account.provider_id,
                            "Failed to parse ID token for provider logout"
                        );

                        None
                    }
                });

        match oidc_client.end_session_url(id_token_hint.as_ref(), post_logout_redirect_uri, state) {
            Ok(Some(url)) => {
                tracing::info!(
                    provider = %account.provider_id,
                    "Provider logout URL generated successfully"
                );

                return Some(url);
            }
            Ok(None) => {
                tracing::debug!(
                    provider = %account.provider_id,
                    "Provider does not advertise an end-session endpoint"
                );
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    provider = %account.provider_id,
                    "Failed to create provider logout URL"
                );
            }
        }
    }

    tracing::debug!("No provider logout URL could be generated");

    None
}

// -------------------- Account Token Refresh --------------------

/// Refreshes an account's OAuth access token and persists the updated account.
///
/// When `force` is `false`, the token is refreshed only when its recorded
/// expiration time is within five seconds. When `force` is `true`, a refresh
/// is attempted regardless of the recorded expiration time.
pub async fn refresh_account<P>(
    store: &AuthrStore<P>,
    plugin_ctx: &AuthPluginContext,
    account: &mut Account,
    force: bool,
) -> Result<(), AuthUtilityError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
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
        .ok_or(AuthUtilityError::RefreshTokenMissing)?;

    let oauth = plugin_ctx
        .oauth2_client(&account.provider_id)
        .ok_or(AuthUtilityError::ProviderClientMissing)?;

    let response = oauth
        .refresh_token(refresh_token)
        .await
        .map_err(|error| AuthUtilityError::OAuthOperationFailed(error.to_string()))?;

    account.access_token = Some(response.access_token().secret().to_owned());

    // ----- Update Rotated Tokens
    if let Some(refresh_token) = response.refresh_token() {
        account.refresh_token = Some(refresh_token.secret().to_owned());
    }

    // ----- Update Token Expiration
    if let Some(expires_in) = response.expires_in() {
        account.access_token_expires_at =
            Some(now + Duration::seconds(expires_in.as_secs() as i64));
    }

    // ----- Update Scopes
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

    // ----- Persist Updated Account
    store
        .update_account(account.clone())
        .await
        .map_err(|_| AuthUtilityError::DatabaseError)?;

    Ok(())
}
