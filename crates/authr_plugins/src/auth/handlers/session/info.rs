use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract};

use authr_core::{AuthrDatabase, GlobalContext};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::{
    AuthPluginContext,
    cookies::{build_removal_session_cookie, extract_session_token},
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    middleware::get_authenticated_session,
    types::User,
    utils::{is_session_fresh, refresh_session},
};

// -------------------- Get Session --------------------

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub id: Uuid,
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GetSessionResponse {
    pub session: SessionResponse,
    pub user: User,
}

#[utoipa::path(
    get,
    path = "/get-session",
    operation_id = "getSession",
    tag = "Authentication",
    description = "Retrieves the current session and its associated user. Returns null when no valid session exists.",
    responses(
        (status = 200, description = "Current session, or null if no valid session exists.", body = Option<GetSessionResponse>)
    )
)]
#[tracing::instrument(name = "auth.get_session", skip_all)]
pub async fn get_session<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;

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
    let session_cfg = &plugin_ctx.config.security.session;
    let Some((session, refreshed)) = refresh_session(
        store,
        session,
        session_cfg.disable_refresh,
        session_cfg.update_age,
        session_cfg.expires_in,
    )
    .await?
    else {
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
    let is_fresh = is_session_fresh(&session, plugin_ctx.config.security.session.fresh_age);
    tracing::debug!(user_id = %user.id, is_fresh, "Session retrieved successfully");

    Ok(HttpResponse::Ok().json(Some(GetSessionResponse {
        session: SessionResponse {
            id: session.id,
            user_id: session.user_id,
            expires_at: session.expires_at,
            created_at: session.created_at,
            ip_address: session.ip_address,
            user_agent: session.user_agent,
        },
        user,
    })))
}

// -------------------- List Sessions --------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct ListSessionsResponse {
    pub sessions: Vec<SessionResponse>,
}

#[utoipa::path(
    get,
    path = "/list-sessions",
    operation_id = "listSessions",
    tag = "Authentication",
    description = "Retrieves all active sessions belonging to the authenticated user.",
    responses(
        (status = 200, description = "Active sessions retrieved successfully.", body = ListSessionsResponse)
    )
)]
#[tracing::instrument(name = "auth.list_sessions", skip_all)]
pub async fn list_sessions<D>(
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
    let config = &plugin_ctx.config;

    let current_session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(ServerError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(ServerError::InvalidCredentials.into());
    }

    // ----- Validate Session Freshness
    let fresh_age = config.security.session.fresh_age;
    if fresh_age > Duration::zero() && Utc::now() >= current_session.created_at + fresh_age {
        return Err(ServerError::SessionNotFresh.into());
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
    Ok(HttpResponse::Ok().json(ListSessionsResponse {
        sessions: sessions
            .into_iter()
            .map(|session| SessionResponse {
                id: session.id,
                user_id: session.user_id,
                expires_at: session.expires_at,
                created_at: session.created_at,
                ip_address: session.ip_address,
                user_agent: session.user_agent,
            })
            .collect(),
    }))
}
