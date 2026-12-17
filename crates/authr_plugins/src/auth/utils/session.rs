use std::error::Error;

use authr_core::AuthrStore;
use chrono::{Duration, Utc};
use uniroute::Extensions;
use uuid::Uuid;

use crate::auth::{
    AuthPluginConfig, database::operations::AuthDatabaseOperations,
    middleware::AuthenticatedSession, types::Session,
};

use super::AuthUtilityError;

// -------------------- Session Lifetime --------------------

/// Returns the lifetime for a newly created session.
///
/// When `remember_me` is disabled, the lifetime is capped at one day.
/// A zero lifetime causes the session to expire immediately.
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
/// A zero `update_age` makes the session eligible for refresh on every request.
/// A zero `expires_in` causes the refreshed session to expire immediately.
///
/// Returns `None` if the session no longer exists or has expired.
pub async fn refresh_session<P>(
    store: &AuthrStore<P>,
    mut session: Session,
    disable_refresh: bool,
    update_age: Duration,
    expires_in: Duration,
) -> Result<Option<(Session, bool)>, AuthUtilityError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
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

    let Some(updated) = store
        .update_session(session)
        .await
        .map_err(|_| AuthUtilityError::DatabaseError)?
    else {
        return Ok(None);
    };

    Ok(Some((updated, true)))
}

// -------------------- Session Freshness --------------------

/// Determines whether a session is still considered fresh.
///
/// A zero `fresh_age` disables freshness validation.
pub fn is_session_fresh(session: &Session, fresh_age: Duration) -> bool {
    fresh_age == Duration::zero()
        || Utc::now().signed_duration_since(session.created_at) < fresh_age
}

/// A zero `fresh_age` disables freshness validation.
pub fn ensure_fresh_session(
    plugin_cfg: &AuthPluginConfig,
    session: &Session,
) -> Result<(), AuthUtilityError> {
    let fresh_age = plugin_cfg.security.session.fresh_age;

    if fresh_age == Duration::zero() {
        return Ok(());
    }

    let fresh_until = session.created_at + fresh_age;

    if Utc::now() >= fresh_until {
        return Err(AuthUtilityError::SessionNotFresh);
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
    store: &AuthrStore<P>,
    plugin_cfg: &AuthPluginConfig,
    user_id: Uuid,
    session_id: Uuid,
) -> Result<Session, AuthUtilityError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    let now = Utc::now();

    let sessions = store
        .find_sessions_by_user_id(&user_id.to_string())
        .await
        .map_err(|_| AuthUtilityError::DatabaseError)?;

    let session = sessions
        .into_iter()
        .find(|session| session.id == session_id)
        .ok_or(AuthUtilityError::AccountLinkSessionInvalid)?;

    if session.user_id != user_id || session.expires_at <= now {
        return Err(AuthUtilityError::AccountLinkSessionInvalid);
    }

    ensure_fresh_session(plugin_cfg, &session)?;

    Ok(session)
}

// -------------------- Session Resolution --------------------

/// Resolves a session token into its associated authenticated session.
///
/// Returns `Ok(None)` when the session is missing, expired, or its user
/// no longer exists. Expired and orphaned sessions are deleted from storage.
#[tracing::instrument(target = "middleware::session::resolve_session", skip_all, err)]
pub async fn resolve_session<P>(
    store: &AuthrStore<P>,
    cfg: &AuthPluginConfig,
    session_token: &str,
) -> Result<Option<AuthenticatedSession>, Box<dyn Error>>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    // ----- Find Session
    let Some(session) = store.find_session_by_token(session_token).await? else {
        return Ok(None);
    };

    // ----- Check Session Expiration
    if session.expires_at <= Utc::now() {
        store.delete_session_by_token(session_token).await?;

        tracing::debug!(
            session_id = %session.id,
            "Deleted expired session"
        );

        return Ok(None);
    }

    // ----- Refresh Session if Necessary
    let Some((session, refreshed)) = refresh_session(
        store,
        session,
        cfg.security.session.disable_refresh,
        cfg.security.session.update_age,
        cfg.security.session.expires_in,
    )
    .await?
    else {
        return Ok(None);
    };

    // ----- Check Session Expiration After Refresh
    if session.expires_at <= Utc::now() {
        store.delete_session_by_token(session_token).await?;

        tracing::debug!(
            session_id = %session.id,
            "Deleted session that expired during refresh"
        );

        return Ok(None);
    }

    // ----- Check Session Freshness
    let is_fresh = is_session_fresh(&session, cfg.security.session.fresh_age);

    // ----- Retrieve Associated User
    let user_id = session.user_id.to_string();

    let Some(user) = store.find_user_by_id(&user_id).await? else {
        store.delete_session_by_token(session_token).await?;

        tracing::debug!(
            session_id = %session.id,
            user_id,
            "Deleted session belonging to a missing user"
        );

        return Ok(None);
    };

    // ----- Build Authenticated Session
    Ok(Some(AuthenticatedSession {
        session,
        user,
        token: session_token.to_owned(),
        is_fresh,
        refreshed,
    }))
}

/// Extracts the authenticated session from the request extensions (if any).
pub fn get_authenticated_session(extensions: &Extensions) -> Option<&AuthenticatedSession> {
    extensions.get::<AuthenticatedSession>()
}
