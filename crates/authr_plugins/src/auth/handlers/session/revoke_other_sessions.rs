use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    utils::ensure_fresh_session, utils::get_authenticated_session,
};

// -------------------- Constants --------------------

pub const REVOKE_OTHER_SESSIONS_PATH: &str = "/revoke-other-sessions";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RevokeOtherSessionsResponse {
    pub success: bool,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum RevokeOtherSessionsError {
    Unauthenticated,
    InvalidCredentials,
    SessionNotFresh,
    DatabaseError,
}

impl RevokeOtherSessionsError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated | Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::SessionNotFresh => StatusCode::FORBIDDEN,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for RevokeOtherSessionsError {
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

impl ToResponse for RevokeOtherSessionsError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = REVOKE_OTHER_SESSIONS_PATH,
    operation_id = "revokeOtherSessions",
    tag = "Authentication",
    responses(
        (status = 200, description = "Other sessions revoked", body = RevokeOtherSessionsResponse),
        (status = 401, description = "Authentication required or credentials are invalid.", body = ErrorResponse),
        (status = 403, description = "The current session is not fresh.", body = ErrorResponse),
        (status = 500, description = "Database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.revoke_other_sessions", skip_all, err)]
pub async fn revoke_other_sessions<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
) -> Result<HttpResponse, RevokeOtherSessionsError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();

        let authenticated = get_authenticated_session(&extensions)
            .ok_or(RevokeOtherSessionsError::Unauthenticated)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Current Session
    let current_session = store
        .find_session_by_token(&session_token)
        .await
        .map_err(|_| RevokeOtherSessionsError::DatabaseError)?
        .ok_or(RevokeOtherSessionsError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(RevokeOtherSessionsError::InvalidCredentials);
    }

    ensure_fresh_session(&plugin_ctx.config, &current_session)
        .map_err(|_| RevokeOtherSessionsError::SessionNotFresh)?;

    // ----- Revoke Other Sessions
    store
        .delete_other_sessions(&user_id, &current_session.id.to_string())
        .await
        .map_err(|_| RevokeOtherSessionsError::DatabaseError)?;

    tracing::info!("Other user sessions revoked");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(RevokeOtherSessionsResponse { success: true }))
}
