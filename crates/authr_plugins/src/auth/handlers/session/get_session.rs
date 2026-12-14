use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use super::SessionResponse;
use crate::auth::{
    AuthPluginContext,
    cookies::{build_removal_session_cookie, extract_session_token},
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    types::User,
    utils::{is_session_fresh, refresh_session},
};

// -------------------- Constants --------------------

pub const GET_SESSION_PATH: &str = "/get-session";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct GetSessionResponse {
    pub session: SessionResponse,
    pub user: User,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum GetSessionError {
    DatabaseError,
    SessionRefreshFailed,
}

impl GetSessionError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::DatabaseError | Self::SessionRefreshFailed => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for GetSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::DatabaseError => "Database operation failed",
            Self::SessionRefreshFailed => "Session refresh failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for GetSessionError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = "/get-session",
    operation_id = "getSession",
    tag = "Authentication",
    description = "Retrieves the current session and its associated user. Returns null when no valid session exists.",
    responses(
        (status = 200, description = "Current session, or null if no valid session exists.", body = Option<GetSessionResponse>),
        (status = 500, description = "Database operation or session refresh failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.get_session", skip_all, err)]
pub async fn get_session<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
) -> Result<HttpResponse, GetSessionError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    // ----- Extract Session Token
    let Some(token) = extract_session_token(&req) else {
        return Ok(HttpResponse::Ok().json(json!(null)));
    };

    // ----- Retrieve Session
    let Some(session) = store
        .find_session_by_token(&token)
        .await
        .map_err(|_| GetSessionError::DatabaseError)?
    else {
        tracing::debug!("Session not found");

        return Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!(null)));
    };

    // ----- Validate Session Expiration
    if session.expires_at <= Utc::now() {
        store
            .delete_session_by_token(&token)
            .await
            .map_err(|_| GetSessionError::DatabaseError)?;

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
    .await
    .map_err(|_| GetSessionError::SessionRefreshFailed)?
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

    let Some(user) = store
        .find_user_by_id(&user_id)
        .await
        .map_err(|_| GetSessionError::DatabaseError)?
    else {
        store
            .delete_session_by_token(&token)
            .await
            .map_err(|_| GetSessionError::DatabaseError)?;

        tracing::debug!(
            user_id = %user_id,
            "Session deleted because its user no longer exists"
        );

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
