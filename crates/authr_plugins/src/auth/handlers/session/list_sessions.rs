use std::fmt;

use chrono::{Duration, Utc};
use serde::Serialize;
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use super::SessionResponse;
use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    utils::get_authenticated_session,
};

// -------------------- Constants --------------------

pub const LIST_SESSIONS_PATH: &str = "/list-sessions";

// -------------------- Types --------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct ListSessionsResponse {
    pub sessions: Vec<SessionResponse>,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum ListSessionsError {
    Unauthenticated,
    InvalidCredentials,
    SessionNotFresh,
    DatabaseError,
}

impl ListSessionsError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated | Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::SessionNotFresh => StatusCode::FORBIDDEN,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for ListSessionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::InvalidCredentials => "Invalid credentials",
            Self::SessionNotFresh => "Session is not fresh",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for ListSessionsError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = LIST_SESSIONS_PATH,
    operation_id = "listSessions",
    tag = "Authentication",
    description = "Retrieves all active sessions belonging to the authenticated user.",
    responses(
        (status = 200, description = "Active sessions retrieved successfully.", body = ListSessionsResponse),
        (status = 401, description = "Authentication required or credentials are invalid.", body = ErrorResponse),
        (status = 403, description = "The current session is not fresh.", body = ErrorResponse),
        (status = 500, description = "Database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.list_sessions", skip_all, err)]
pub async fn list_sessions<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
) -> Result<HttpResponse, ListSessionsError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();

        let authenticated =
            get_authenticated_session(&extensions).ok_or(ListSessionsError::Unauthenticated)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Current Session
    let config = &plugin_ctx.config;

    let current_session = store
        .find_session_by_token(&session_token)
        .await
        .map_err(|_| ListSessionsError::DatabaseError)?
        .ok_or(ListSessionsError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(ListSessionsError::InvalidCredentials);
    }

    // ----- Validate Session Freshness
    let fresh_age = config.security.session.fresh_age;

    if fresh_age > Duration::zero() && Utc::now() >= current_session.created_at + fresh_age {
        return Err(ListSessionsError::SessionNotFresh);
    }

    // ----- Retrieve Active Sessions
    let sessions = store
        .find_sessions_by_user_id(&user_id)
        .await
        .map_err(|_| ListSessionsError::DatabaseError)?;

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
