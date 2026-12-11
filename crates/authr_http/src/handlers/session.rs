use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract};

use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};

use crate::{
    cookies::{build_removal_session_cookie, extract_session_token},
    error::ServerError,
    middleware::session::get_authenticated_session,
};

// -------------------- Get Session --------------------

#[tracing::instrument(name = "auth.get_session", skip_all)]
pub async fn get_session<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();

    // ----- Extract Session Token
    let Some(token) = extract_session_token(&req) else {
        return Ok(HttpResponse::Ok().json(json!(null)));
    };

    // ----- Retrieve Session
    let Some(session) = store.find_session_by_token(&token).await? else {
        tracing::debug!("Session not found");

        return Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!(null)));
    };

    // ----- Validate Session Expiration
    if session.expires_at <= Utc::now() {
        store.delete_session_by_token(&token).await?;

        tracing::debug!("Expired session deleted");

        return Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!(null)));
    }

    // ----- Refresh Session
    let Some((session, refreshed)) = ctx.refresh_session(session).await? else {
        tracing::debug!("Session could not be refreshed");
        return Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!(null)));
    };

    if refreshed {
        tracing::debug!("Session refreshed");
    }

    // ----- Retrieve Session User
    let user_id = session.user_id.to_string();
    let Some(user) = store.find_user_by_id(&user_id).await? else {
        store.delete_session_by_token(&token).await?;

        tracing::debug!(user_id = %user_id, "Session deleted because its user no longer exists");

        return Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!(null)));
    };

    // ----- Build Response
    let is_fresh = ctx.is_session_fresh(&session);
    tracing::debug!(user_id = %user.id, is_fresh, "Session retrieved successfully");

    Ok(HttpResponse::Ok().json(json!({
        "session": {
            "id": session.id,
            "userId": session.user_id,
            "expiresAt": session.expires_at,
            "createdAt": session.created_at,
            "ipAddress": session.ip_address,
            "userAgent": session.user_agent,
        },
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "emailVerified": user.email_verified,
            "image": user.image,
        },
    })))
}

// -------------------- List Sessions --------------------

#[tracing::instrument(name = "auth.list_sessions", skip_all)]
pub async fn list_sessions<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Current Session
    let store = ctx.store();
    let config = ctx.config();

    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials.into());
    }

    // ----- Validate Session Freshness
    let fresh_age = config.security.session.fresh_age;
    if fresh_age > Duration::zero() && Utc::now() >= current_session.created_at + fresh_age {
        return Err(AuthrCoreError::SessionNotFresh.into());
    }

    // ----- Retrieve Active Sessions
    let sessions = store.find_sessions_by_user_id(&user_id).await?;
    let now = Utc::now();
    let sessions: Vec<_> = sessions
        .into_iter()
        .filter(|session| session.expires_at > now)
        .collect();
    tracing::debug!(session_count = sessions.len(), "Active sessions retrieved");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(json!({
        "sessions": sessions.iter().map(|session| json!({
            "id": session.id,
            "userId": session.user_id,
            "expiresAt": session.expires_at,
            "createdAt": session.created_at,
            "ipAddress": session.ip_address,
            "userAgent": session.user_agent,
        })).collect::<Vec<_>>(),
    })))
}

// -------------------- Revoke Session --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeSessionRequest {
    /// Raw token of the session to revoke.
    pub token: String,
}

#[tracing::instrument(
    name = "auth.revoke_session",
    skip_all,
    fields(has_token = !body.token.is_empty())
)]
pub async fn revoke_session<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<RevokeSessionRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Current Session
    let store = ctx.store();
    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials.into());
    }

    crate::utils::helpers::ensure_fresh_session(&ctx, &current_session)?;

    // ----- Revoke Target Session
    let success = if let Some(session) = store.find_session_by_token(&body.token).await? {
        if session.user_id.to_string() != user_id {
            tracing::debug!("Target session does not belong to user");
            false
        } else {
            store.delete_session_by_token(&body.token).await?;
            tracing::info!("Session revoked");
            true
        }
    } else {
        tracing::debug!("Target session not found");
        false
    };

    // ----- Build Response
    let mut response = HttpResponse::Ok();

    if success && body.token == session_token {
        return Ok(response.cookie(build_removal_session_cookie()).json(json!({
            "success": true,
        })));
    }

    Ok(response.json(json!({
        "success": success,
    })))
}

// -------------------- Revoke All Sessions --------------------

#[tracing::instrument(name = "auth.revoke_sessions", skip_all)]
pub async fn revoke_sessions<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Current Session
    let store = ctx.store();
    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials.into());
    }

    crate::utils::helpers::ensure_fresh_session(&ctx, &current_session)?;

    // ----- Revoke User Sessions
    store.delete_user_sessions(&user_id).await?;
    tracing::info!("All user sessions revoked");

    // ----- Clear Session Cookie
    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(json!({
            "success": true,
        })))
}

// -------------------- Revoke Other Sessions --------------------

#[tracing::instrument(name = "auth.revoke_other_sessions", skip_all)]
pub async fn revoke_other_sessions<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Current Session
    let store = ctx.store();
    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials.into());
    }

    crate::utils::helpers::ensure_fresh_session(&ctx, &current_session)?;

    // ----- Revoke Other Sessions
    store
        .delete_other_sessions(&user_id, &current_session.id.to_string())
        .await?;
    tracing::info!("Other user sessions revoked");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(json!({
        "success": true,
    })))
}
