use chrono::{DateTime, Duration, Utc};

use crate::auth::types::Account;

// -------------------- Token State --------------------

/// A refresh is needed when the account has a refresh token and either:
/// - The access token has no recorded expiration time.
/// - The access token expires within the next five seconds.
pub fn needs_token_refresh(account: &Account) -> bool {
    account.refresh_token.is_some()
        && account
            .access_token_expires_at
            .is_none_or(|expires_at| expires_at <= Utc::now() + Duration::seconds(5))
}

// -------------------- Token Updates --------------------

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
