use std::{collections::HashSet, str::FromStr};

use url::Url;
use uuid::Uuid;

use authr_core::{AuthrPool, config::AuthrConfig};
use authr_oauth::CoreIdToken;

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, error::ServerError,
};

/// Resolves an optional callback URL.
///
/// Relative callback URLs are resolved against the trusted request origin.
/// Absolute callback URLs are preserved when they belong to a trusted origin.
///
/// Returns `None` when no callback URL is provided.
pub fn resolve_callback_url(
    authr_cfg: &AuthrConfig,
    request_origin: &str,
    callback_url: Option<&str>,
) -> Result<Option<String>, ServerError> {
    let Some(callback_url) = callback_url else {
        return Ok(None);
    };

    // ----- Validate Callback URL
    if !authr_cfg.is_callback_allowed(callback_url) {
        return Err(ServerError::InvalidCallbackUrl.into());
    }

    // ----- Resolve Relative Callback URL
    if callback_url.starts_with('/') {
        let origin = Url::parse(request_origin).map_err(|_| ServerError::InvalidRequestOrigin)?;

        if !authr_cfg.is_origin_allowed(&origin.origin().ascii_serialization()) {
            return Err(ServerError::InvalidRequestOrigin.into());
        }

        let callback = origin
            .join(callback_url)
            .map_err(|_| ServerError::InvalidCallbackUrl)?;

        return Ok(Some(callback.into()));
    }

    // ----- Preserve Absolute Callback URL
    let callback = Url::parse(callback_url).map_err(|_| ServerError::InvalidCallbackUrl)?;

    Ok(Some(callback.into()))
}

/// Builds the email verification URL.
///
/// Expects `request_origin` and `callback_url` to have already been resolved
/// against the configured base URL. This function only appends the verification
/// path and query parameters.
pub fn build_verify_email_url(
    request_origin: &str,
    base_path: &str,
    token: &str,
    callback_url: Option<&str>,
) -> Result<String, ServerError> {
    let mut verification_url =
        Url::parse(request_origin).map_err(|_| ServerError::InvalidCallbackUrl)?;

    {
        let mut segments = verification_url
            .path_segments_mut()
            .map_err(|_| ServerError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("verify-email");
    }

    {
        let mut query = verification_url.query_pairs_mut();
        query.append_pair("token", token);

        if let Some(callback_url) = callback_url {
            query.append_pair("callbackURL", callback_url);
        }
    }

    Ok(verification_url.into())
}

/// Builds the password reset callback URL.
///
/// Expects `request_origin` and `callback_url` to have already been resolved
/// against the configured base URL. The callback URL is appended as a query
/// parameter when provided.
pub fn build_password_reset_url(
    request_origin: &str,
    base_path: &str,
    token: &str,
    callback_url: Option<&str>,
) -> Result<String, ServerError> {
    let mut reset_url = Url::parse(request_origin).map_err(|_| ServerError::InvalidCallbackUrl)?;

    {
        let mut segments = reset_url
            .path_segments_mut()
            .map_err(|_| ServerError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("reset-password");
        segments.push(token);
    }

    if let Some(callback_url) = callback_url {
        reset_url
            .query_pairs_mut()
            .append_pair("callbackURL", callback_url);
    }

    Ok(reset_url.into())
}

/// Builds the delete-user verification URL.
///
/// Expects `request_origin` and `callback_url` to have already been resolved
/// against the configured base URL. This function only appends the deletion
/// callback path and query parameters.
pub fn build_delete_user_url(
    request_origin: &str,
    base_path: &str,
    token: &str,
    callback_url: Option<&str>,
) -> Result<Url, ServerError> {
    let mut delete_url = Url::parse(request_origin).map_err(|_| ServerError::InvalidCallbackUrl)?;

    {
        let mut segments = delete_url
            .path_segments_mut()
            .map_err(|_| ServerError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("delete-user");
        segments.push("callback");
    }

    {
        let mut query = delete_url.query_pairs_mut();
        query.append_pair("token", token);

        if let Some(callback_url) = callback_url {
            query.append_pair("callbackURL", callback_url);
        }
    }

    Ok(delete_url)
}

/// Builds the OAuth callback URL for the specified provider.
///
/// Expects `request_origin` to have already been resolved
/// against the configured base URL
pub fn get_provider_callback_url(
    request_origin: &str,
    base_path: &str,
    provider_id: &str,
) -> Result<Url, ServerError> {
    // ----- Parse request origin
    let mut url = Url::parse(request_origin).map_err(|_| ServerError::InvalidCallbackUrl)?;

    // ----- Append callback path
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| ServerError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("callback");
        segments.push(provider_id);
    }

    Ok(url)
}

/// Creates a logout URL for one of the user's linked OIDC providers.
///
/// Linked accounts are considered in descending order of their update time.
/// Each provider is attempted at most once.
///
/// Returns `None` when no linked provider supports RP-initiated logout,
/// when no provider can generate a logout URL, or when linked accounts
/// cannot be retrieved.
pub async fn create_provider_logout_url<P>(
    store: &AuthrPool<P>,
    plugin_ctx: &AuthPluginContext,
    user_id: Uuid,
    post_logout_redirect_uri: Option<&Url>,
    state: Option<&str>,
) -> Option<Url>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    // ----- Retrieve linked accounts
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

    // ----- Filter and sort OIDC accounts
    let mut accounts: Vec<_> = accounts
        .into_iter()
        .filter(|account| plugin_ctx.oidc_client(&account.provider_id).is_some())
        .collect();

    accounts.sort_by_key(|account| std::cmp::Reverse(account.updated_at));

    // ----- Generate provider logout URL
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

        // ----- Parse ID token hint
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

        // ----- Resolve logout URL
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
