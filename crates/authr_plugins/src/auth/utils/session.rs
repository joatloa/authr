use authr_core::AuthrPool;
use chrono::{Duration, Utc};
use uuid::Uuid;

use crate::{
    auth::{
        AuthPluginConfig, database::operations::AuthDatabaseOperations, error::ServerError,
        types::Session,
    },
    common::DatabaseOperationsError,
};

// -------------------- Session Lifetime --------------------

/// Returns the lifetime for a newly created session.
///
/// When `remember_me` is disabled, the lifetime is capped at one day.
pub fn session_lifetime(plugin_cfg: &AuthPluginConfig, remember_me: bool) -> Duration {
    if remember_me {
        plugin_cfg.security.session.expires_in
    } else {
        plugin_cfg
            .security
            .session
            .expires_in
            .min(Duration::days(1))
    }
}

// -------------------- Session Refresh --------------------

/// Refreshes a session when its update age has elapsed.
///
/// Returns `None` if the session no longer exists or has expired.
pub async fn refresh_session<P>(
    store: &AuthrPool<P>,
    mut session: Session,
    disable_refresh: bool,
    update_age: Duration,
    expires_in: Duration,
) -> Result<Option<(Session, bool)>, DatabaseOperationsError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let now = Utc::now();

    // ----- Expiration
    if session.expires_at <= now {
        return Ok(None);
    }

    // ----- Refresh Policy
    if disable_refresh {
        return Ok(Some((session, false)));
    }

    if now.signed_duration_since(session.updated_at) < update_age {
        return Ok(Some((session, false)));
    }

    // ----- Update Session
    session.expires_at = now + expires_in;

    let Some(updated) = store.update_session(session).await? else {
        return Ok(None);
    };

    Ok(Some((updated, true)))
}

// -------------------- Session Freshness --------------------

/// Determines whether a session is still considered fresh.
pub fn is_session_fresh(session: &Session, fresh_age: Duration) -> bool {
    Utc::now().signed_duration_since(session.created_at) < fresh_age
}

/// A zero `fresh_age` disables freshness validation.
pub fn ensure_fresh_session(
    plugin_cfg: &AuthPluginConfig,
    session: &Session,
) -> Result<(), ServerError> {
    let fresh_age = plugin_cfg.security.session.fresh_age;

    if fresh_age == Duration::zero() {
        return Ok(());
    }

    let fresh_until = session.created_at + fresh_age;

    if Utc::now() >= fresh_until {
        return Err(ServerError::SessionNotFresh.into());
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
pub async fn validate_link_session<P>(
    store: &AuthrPool<P>,
    plugin_cfg: &AuthPluginConfig,
    user_id: Uuid,
    session_id: Uuid,
) -> Result<Session, ServerError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let now = Utc::now();

    let sessions = store.find_sessions_by_user_id(&user_id.to_string()).await?;

    let session = sessions
        .into_iter()
        .find(|session| session.id == session_id)
        .ok_or(ServerError::AccountLinkSessionInvalid)?;

    if session.user_id != user_id || session.expires_at <= now {
        return Err(ServerError::AccountLinkSessionInvalid.into());
    }

    if session.created_at < now - plugin_cfg.security.session.fresh_age {
        return Err(ServerError::SessionNotFresh.into());
    }

    Ok(session)
}
