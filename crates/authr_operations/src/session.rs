use chrono::{Duration, Utc};

use authr_common::types::{Session, User};
use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};

use crate::utils::ensure_fresh_session;

// -------------------- Get Session --------------------

#[derive(Debug, Clone)]
pub struct SessionWithUser {
    pub session: Session,
    pub user: User,
    pub is_fresh: bool,
}

#[tracing::instrument(target = "operations::session::get_session", skip_all, err)]
pub async fn get_session<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    token: &str,
) -> Result<Option<SessionWithUser>, AuthrCoreError> {
    let store = ctx.store();

    // ----- Retrieve session
    let Some(session) = store.find_session_by_token(token).await? else {
        tracing::debug!("Session not found");
        return Ok(None);
    };

    // ----- Check session expiration
    if session.expires_at <= Utc::now() {
        store.delete_session_by_token(token).await?;

        tracing::debug!("Expired session deleted");

        return Ok(None);
    }

    // ----- Refresh session
    let Some((session, refreshed)) = ctx.refresh_session(session).await? else {
        tracing::debug!("Session could not be refreshed");
        return Ok(None);
    };

    if refreshed {
        tracing::debug!("Session refreshed");
    }

    // ----- Retrieve associated user
    let user_id = session.user_id.to_string();

    let Some(user) = store.find_user_by_id(&user_id).await? else {
        store.delete_session_by_token(token).await?;

        tracing::debug!(
            user_id = %user_id,
            "Session deleted because its user no longer exists"
        );

        return Ok(None);
    };

    // ----- Determine session freshness
    let is_fresh = ctx.is_session_fresh(&session);

    tracing::debug!(
        user_id = %user.id,
        is_fresh,
        "Session retrieved successfully"
    );

    Ok(Some(SessionWithUser {
        session,
        user,
        is_fresh,
    }))
}

// -------------------- List Sessions --------------------

#[tracing::instrument(
    target = "operations::session::list_sessions",
    skip_all,
    fields(user_id = %user_id),
    err
)]
pub async fn list_sessions<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    user_id: &str,
    current_session_token: &str,
) -> Result<Vec<Session>, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Validate current session authoritatively
    let Some(current_session) = store.find_session_by_token(current_session_token).await? else {
        return Err(AuthrCoreError::InvalidCredentials);
    };

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials);
    }

    // ----- Check session freshness
    let fresh_age = config.session.fresh_age;

    if fresh_age > Duration::zero() {
        let fresh_until = current_session.created_at + fresh_age;

        if Utc::now() >= fresh_until {
            return Err(AuthrCoreError::SessionNotFresh);
        }
    }

    // ----- Retrieve active sessions
    let sessions = store.find_sessions_by_user_id(user_id).await?;

    let now = Utc::now();

    let sessions: Vec<_> = sessions
        .into_iter()
        .filter(|session| session.expires_at > now)
        .collect();

    tracing::debug!(session_count = sessions.len(), "Active sessions retrieved");

    Ok(sessions)
}

// -------------------- Revoke Session --------------------

#[tracing::instrument(
    target = "operations::session::revoke_session",
    skip_all,
    fields(user_id = %user_id),
    err
)]
pub async fn revoke_session<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    user_id: &str,
    current_session_token: &str,
    token_to_revoke: &str,
) -> Result<bool, AuthrCoreError> {
    let store = ctx.store();

    // ----- Validate current session authoritatively
    let Some(current_session) = store.find_session_by_token(current_session_token).await? else {
        return Err(AuthrCoreError::InvalidCredentials);
    };

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials);
    }

    // ----- Check session freshness
    ensure_fresh_session(ctx, &current_session)?;

    // ----- Find target session
    let Some(session) = store.find_session_by_token(token_to_revoke).await? else {
        tracing::debug!("Target session not found");
        return Ok(false);
    };

    // ----- Verify ownership
    if session.user_id.to_string() != user_id {
        tracing::debug!("Target session does not belong to user");
        return Ok(false);
    }

    // ----- Revoke session
    store.delete_session_by_token(token_to_revoke).await?;

    tracing::info!("Session revoked");

    Ok(true)
}

// -------------------- Revoke All Sessions --------------------

#[tracing::instrument(
    target = "operations::session::revoke_sessions",
    skip_all,
    fields(user_id = %user_id),
    err
)]
pub async fn revoke_sessions<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    user_id: &str,
    current_session_token: &str,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    // ----- Validate current session authoritatively
    let Some(current_session) = store.find_session_by_token(current_session_token).await? else {
        return Err(AuthrCoreError::InvalidCredentials);
    };

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials);
    }

    // ----- Check session freshness
    ensure_fresh_session(ctx, &current_session)?;

    // ----- Revoke user sessions
    store.delete_user_sessions(user_id).await?;

    tracing::info!("All user sessions revoked");

    Ok(())
}

// -------------------- Revoke Other Sessions --------------------

#[tracing::instrument(
    target = "operations::session::revoke_other_sessions",
    skip_all,
    fields(user_id = %user_id),
    err
)]
pub async fn revoke_other_sessions<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    user_id: &str,
    current_session_token: &str,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    // ----- Validate current session authoritatively
    let Some(current_session) = store.find_session_by_token(current_session_token).await? else {
        return Err(AuthrCoreError::InvalidCredentials);
    };

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials);
    }

    // ----- Check session freshness
    ensure_fresh_session(ctx, &current_session)?;

    // ----- Revoke other sessions
    let session_id = current_session.id.to_string();

    store.delete_other_sessions(user_id, &session_id).await?;

    tracing::info!("Other user sessions revoked");

    Ok(())
}
