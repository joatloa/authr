use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract};
use utoipa::ToSchema;

use authr_core::{AuthrDatabase, GlobalContext};

use crate::auth::{
    AuthPluginContext, cookies::build_removal_session_cookie,
    database::operations::AuthDatabaseOperations, error::ServerError,
    middleware::get_authenticated_session, utils::ensure_fresh_session,
};

#[derive(Debug, Serialize, ToSchema)]
pub struct RevokeSessionResponse {
    pub success: bool,
}

// -------------------- Revoke Session --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeSessionRequest {
    /// Raw token of the session to revoke.
    pub token: String,
}

#[utoipa::path(
    post,
    path = "/revoke-session",
    operation_id = "revokeSession",
    tag = "Authentication",
    request_body = RevokeSessionRequest,
    responses(
        (status = 200, description = "Session revocation result", body = RevokeSessionResponse)
    )
)]
#[tracing::instrument(
    name = "auth.revoke_session",
    skip_all,
    fields(has_token = !body.token.is_empty())
)]
pub async fn revoke_session<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<RevokeSessionRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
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
    let store = &global_ctx.database;
    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(ServerError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(ServerError::InvalidCredentials.into());
    }

    ensure_fresh_session(&plugin_ctx.config, &current_session)?;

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
        return Ok(response
            .cookie(build_removal_session_cookie())
            .json(RevokeSessionResponse { success: true }));
    }

    Ok(response.json(RevokeSessionResponse { success }))
}

// -------------------- Revoke All Sessions --------------------

#[utoipa::path(
    post,
    path = "/revoke-sessions",
    operation_id = "revokeSessions",
    tag = "Authentication",
    responses(
        (status = 200, description = "All sessions revoked", body = RevokeSessionResponse)
    )
)]
#[tracing::instrument(name = "auth.revoke_sessions", skip_all)]
pub async fn revoke_sessions<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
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
    let store = &global_ctx.database;
    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(ServerError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(ServerError::InvalidCredentials.into());
    }

    ensure_fresh_session(&plugin_ctx.config, &current_session)?;

    // ----- Revoke User Sessions
    store.delete_user_sessions(&user_id).await?;
    tracing::info!("All user sessions revoked");

    // ----- Clear Session Cookie
    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(RevokeSessionResponse { success: true }))
}

// -------------------- Revoke Other Sessions --------------------

#[utoipa::path(
    post,
    path = "/revoke-other-sessions",
    operation_id = "revokeOtherSessions",
    tag = "Authentication",
    responses(
        (status = 200, description = "Other sessions revoked", body = RevokeSessionResponse)
    )
)]
#[tracing::instrument(name = "auth.revoke_other_sessions", skip_all)]
pub async fn revoke_other_sessions<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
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
    let store = &global_ctx.database;
    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(ServerError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(ServerError::InvalidCredentials.into());
    }

    ensure_fresh_session(&plugin_ctx.config, &current_session)?;

    // ----- Revoke Other Sessions
    store
        .delete_other_sessions(&user_id, &current_session.id.to_string())
        .await?;
    tracing::info!("Other user sessions revoked");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(RevokeSessionResponse { success: true }))
}
