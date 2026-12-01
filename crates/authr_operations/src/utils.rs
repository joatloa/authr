use std::{collections::HashSet, str::FromStr};

use chrono::{DateTime, Duration, Utc};
use url::Url;
use uuid::Uuid;

use authr_common::types::{Account, Session};
use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};
use authr_oauth::{CoreIdToken, TokenResponse};

// -------------------- Urls --------------------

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
) -> Result<String, AuthrCoreError> {
    let mut verification_url =
        Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    {
        let mut segments = verification_url
            .path_segments_mut()
            .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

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
) -> Result<String, AuthrCoreError> {
    let mut reset_url =
        Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    {
        let mut segments = reset_url
            .path_segments_mut()
            .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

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
) -> Result<Url, AuthrCoreError> {
    let mut delete_url =
        Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    {
        let mut segments = delete_url
            .path_segments_mut()
            .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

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

/// Resolves the request origin against the configured base URL.
///
/// The incoming origin is used to determine the request host and scheme.
/// `BaseUrl` applies the configured host and scheme rules, and the returned
/// value contains only the resolved origin, without a path or query.
pub fn resolve_request_origin<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    request_origin: &str,
) -> Result<String, AuthrCoreError> {
    let origin = Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidRequestOrigin)?;

    let resolved_origin = ctx
        .config()
        .base_url
        .resolve(origin.host_str(), Some(origin.scheme()))
        .map_err(|_| AuthrCoreError::InvalidRequestOrigin)?;

    Ok(resolved_origin.origin().ascii_serialization())
}

/// Resolves an optional callback URL against the configured base URL.
///
/// Relative callback URLs are first resolved against the request origin.
/// The resulting URL must belong to an origin allowed by `BaseUrl`.
/// The callback's path, query, and fragment are preserved.
///
/// Returns `None` when no callback URL is provided.
pub fn resolve_callback_url<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    request_origin: &str,
    callback_url: Option<&str>,
) -> Result<Option<String>, AuthrCoreError> {
    let Some(callback_url) = callback_url else {
        return Ok(None);
    };

    let origin = Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    let callback = origin
        .join(callback_url)
        .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    if !ctx.config().base_url.is_allowed(callback.as_str()) {
        return Err(AuthrCoreError::InvalidCallbackUrl);
    }

    let mut resolved = ctx
        .config()
        .base_url
        .resolve(callback.host_str(), Some(callback.scheme()))
        .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    resolved.set_path(callback.path());
    resolved.set_query(callback.query());
    resolved.set_fragment(callback.fragment());

    Ok(Some(resolved.into()))
}

/// Builds the OAuth callback URL for the specified provider.
///
/// Expects `request_origin` to have already been resolved
/// against the configured base URL
pub fn get_provider_callback_url(
    request_origin: &str,
    base_path: &str,
    provider_id: &str,
) -> Result<Url, AuthrCoreError> {
    // ----- Parse request origin
    let mut url = Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    // ----- Append callback path
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("callback");
        segments.push(provider_id);
    }

    Ok(url)
}

// -------------------- Sessions --------------------

/// A zero `fresh_age` disables freshness validation.
pub fn ensure_fresh_session<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    session: &Session,
) -> Result<(), AuthrCoreError> {
    let fresh_age = ctx.config().security.session.fresh_age;

    if fresh_age == Duration::zero() {
        return Ok(());
    }

    let fresh_until = session.created_at + fresh_age;

    if Utc::now() >= fresh_until {
        return Err(AuthrCoreError::SessionNotFresh);
    }

    Ok(())
}

// -------------------- Session Validation --------------------

/// Retrieves and validates a session for an account-linking operation.
///
/// The session must:
/// - Belong to the specified user.
/// - Match the specified session ID.
/// - Not be expired.
/// - Be within the configured session freshness window.
pub async fn validate_link_session<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    user_id: Uuid,
    session_id: Uuid,
) -> Result<Session, AuthrCoreError> {
    let config = ctx.config();
    let store = ctx.store();

    let now = Utc::now();

    let sessions = store.find_sessions_by_user_id(&user_id.to_string()).await?;

    let session = sessions
        .into_iter()
        .find(|session| session.id == session_id)
        .ok_or(AuthrCoreError::AccountLinkSessionInvalid)?;

    if session.user_id != user_id || session.expires_at <= now {
        return Err(AuthrCoreError::AccountLinkSessionInvalid);
    }

    if session.created_at < now - config.security.session.fresh_age {
        return Err(AuthrCoreError::SessionNotFresh);
    }

    Ok(session)
}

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

// -------------------- Provider Logout --------------------

/// Creates a logout URL for one of the user's linked OIDC providers.
///
/// Linked accounts are considered in descending order of their update time.
/// Each provider is attempted at most once.
///
/// Returns `None` when no linked provider supports RP-initiated logout,
/// when no provider can generate a logout URL, or when linked accounts
/// cannot be retrieved.
pub async fn create_provider_logout_url<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    user_id: Uuid,
    post_logout_redirect_uri: Option<&Url>,
    state: Option<&str>,
) -> Option<Url> {
    // ----- Retrieve linked accounts
    let accounts = match ctx
        .store()
        .find_accounts_by_user_id(&user_id.to_string())
        .await
    {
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
        .filter(|account| ctx.oidc_client(&account.provider_id).is_some())
        .collect();

    accounts.sort_by_key(|account| std::cmp::Reverse(account.updated_at));

    // ----- Generate provider logout URL
    let mut attempted_providers = HashSet::new();

    for account in accounts {
        if !attempted_providers.insert(account.provider_id.clone()) {
            continue;
        }

        let Some(oidc_client) = ctx.oidc_client(&account.provider_id) else {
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
pub async fn refresh_account<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    account: &mut Account,
    force: bool,
) -> Result<(), AuthrCoreError> {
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
        .ok_or(AuthrCoreError::RefreshTokenMissing)?;

    let oauth = ctx
        .oauth2_client(&account.provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;

    let response = oauth
        .refresh_token(refresh_token)
        .await
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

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
    ctx.store()
        .update_account(account.clone())
        .await?
        .ok_or(AuthrCoreError::AccountNotFound)?;

    Ok(())
}
