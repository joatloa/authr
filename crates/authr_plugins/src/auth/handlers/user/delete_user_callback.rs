use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::{AuthrConfig, AuthrPool, middleware::get_request_origin};

use super::VERIFICATION_PREFIX_DELETE_USER;
use crate::auth::{
    AuthPluginContext, cookies::build_removal_session_cookie,
    database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    utils::get_authenticated_session, utils::resolve_callback_url,
};

// -------------------- Constants --------------------

pub const DELETE_USER_CALLBACK_PATH: &str = "/delete-user/callback";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserCallbackRequest {
    pub token: String,

    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DeleteUserCallbackResponse {
    pub success: bool,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum DeleteUserCallbackError {
    FeatureDisabled,
    Unauthenticated,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    InvalidVerificationToken,
    VerificationExpired,
    UserNotFound,
    DatabaseError,
}

impl DeleteUserCallbackError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin
            | Self::InvalidCallbackUrl
            | Self::InvalidVerificationToken
            | Self::VerificationExpired => StatusCode::BAD_REQUEST,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::UserNotFound => StatusCode::NOT_FOUND,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for DeleteUserCallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "User deletion is disabled",
            Self::Unauthenticated => "Authentication required",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::InvalidVerificationToken => "Invalid verification token",
            Self::VerificationExpired => "Verification token has expired",
            Self::UserNotFound => "User not found",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for DeleteUserCallbackError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = DELETE_USER_CALLBACK_PATH,
    operation_id = "deleteUserCallback",
    tag = "Authentication",
    description = "Validates the account deletion token and deletes the authenticated user's account.",
    params(
        ("token" = String, Query, description = "Account deletion verification token."),
        ("callbackURL" = Option<String>, Query, description = "Optional URL to redirect to after deletion.")
    ),
    responses(
        (status = 200, description = "Account deleted successfully.", body = DeleteUserCallbackResponse),
        (status = 302, description = "Redirect after successful account deletion."),
        (status = 400, description = "Invalid request origin, callback URL, or verification token.", body = ErrorResponse),
        (status = 401, description = "Authentication required.", body = ErrorResponse),
        (status = 403, description = "User deletion is disabled.", body = ErrorResponse),
        (status = 404, description = "User not found.", body = ErrorResponse),
        (status = 500, description = "Database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.delete_user_callback", skip_all, err)]
pub async fn delete_user_callback<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: extract::Query<DeleteUserCallbackRequest>,
) -> Result<HttpResponse, DeleteUserCallbackError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let query = query.into_inner();

    // ----- Check feature availability
    let delete_user_cfg = &plugin_ctx.config.security.delete_user;

    if !delete_user_cfg.enabled {
        return Err(DeleteUserCallbackError::FeatureDisabled);
    }

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)
            .ok_or(DeleteUserCallbackError::Unauthenticated)?;

        authenticated.user.id.to_string()
    };

    // ----- Resolve callback URL
    let request_origin =
        get_request_origin(&req).ok_or(DeleteUserCallbackError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, query.callback_url.as_deref())
            .map_err(|_| DeleteUserCallbackError::InvalidCallbackUrl)?;

    // ----- Consume and validate verification
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", query.token);

    let verification = store
        .consume_verification(&identifier)
        .await
        .map_err(|_| DeleteUserCallbackError::DatabaseError)?
        .ok_or(DeleteUserCallbackError::InvalidVerificationToken)?;

    if verification.expires_at <= Utc::now() {
        return Err(DeleteUserCallbackError::VerificationExpired);
    }

    if verification.value != user_id {
        return Err(DeleteUserCallbackError::InvalidVerificationToken);
    }

    // ----- Delete account
    if !store
        .delete_user_by_id(&user_id)
        .await
        .map_err(|_| DeleteUserCallbackError::DatabaseError)?
    {
        return Err(DeleteUserCallbackError::UserNotFound);
    }

    tracing::info!(user_id = %user_id, "Account deletion completed after verification");

    // ----- Redirect or return success
    if let Some(callback_url) = &callback_url {
        return Ok(HttpResponse::Found()
            .append_header((uniroute::header::LOCATION, callback_url.to_owned()))
            .cookie(build_removal_session_cookie())
            .finish());
    }

    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(DeleteUserCallbackResponse { success: true }))
}
