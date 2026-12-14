use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use crate::auth::{
    AuthPluginContext, cookies::build_removal_session_cookie,
    database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    utils::ensure_fresh_session, utils::get_authenticated_session,
};

// -------------------- Constants --------------------

pub const REVOKE_SESSION_PATH: &str = "/revoke-session";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeSessionRequest {
    /// Raw token of the session to revoke.
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RevokeSessionResponse {
    pub success: bool,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum RevokeSessionError {
    Unauthenticated,
    InvalidCredentials,
    SessionNotFresh,
    DatabaseError,
}

impl RevokeSessionError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated | Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::SessionNotFresh => StatusCode::FORBIDDEN,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for RevokeSessionError {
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

impl ToResponse for RevokeSessionError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = REVOKE_SESSION_PATH,
    operation_id = "revokeSession",
    tag = "Authentication",
    request_body = RevokeSessionRequest,
    responses(
        (status = 200, description = "Session revocation result", body = RevokeSessionResponse),
        (status = 401, description = "Authentication required or credentials are invalid.", body = ErrorResponse),
        (status = 403, description = "The current session is not fresh.", body = ErrorResponse),
        (status = 500, description = "Database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(
    name = "auth.revoke_session",
    skip_all,
    fields(has_token = !body.token.is_empty()),
    err
)]
pub async fn revoke_session<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<RevokeSessionRequest>,
) -> Result<HttpResponse, RevokeSessionError>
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
            get_authenticated_session(&extensions).ok_or(RevokeSessionError::Unauthenticated)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Current Session
    let current_session = store
        .find_session_by_token(&session_token)
        .await
        .map_err(|_| RevokeSessionError::DatabaseError)?
        .ok_or(RevokeSessionError::InvalidCredentials)?;

    if current_session.expires_at <= Utc::now() || current_session.user_id.to_string() != user_id {
        return Err(RevokeSessionError::InvalidCredentials);
    }

    ensure_fresh_session(&plugin_ctx.config, &current_session)
        .map_err(|_| RevokeSessionError::SessionNotFresh)?;

    // ----- Revoke Target Session
    let body = body.into_inner();

    let success = if let Some(session) = store
        .find_session_by_token(&body.token)
        .await
        .map_err(|_| RevokeSessionError::DatabaseError)?
    {
        if session.user_id.to_string() != user_id {
            tracing::debug!("Target session does not belong to user");
            false
        } else {
            store
                .delete_session_by_token(&body.token)
                .await
                .map_err(|_| RevokeSessionError::DatabaseError)?;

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
