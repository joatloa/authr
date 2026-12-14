use std::fmt;

use chrono::Utc;
use serde::Deserialize;
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract, header};
use url::Url;
use utoipa::ToSchema;

use authr_core::{AuthrConfig, AuthrPool, middleware::get_request_origin};

use super::VERIFICATION_PREFIX_RESET_PASSWORD;
use crate::auth::{
    database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    utils::resolve_callback_url,
};

// -------------------- Constants --------------------

pub const RESET_PASSWORD_CALLBACK_PATH: &str = "/reset-password/{token}";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct ResetPasswordCallbackPath {
    token: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetPasswordCallbackQuery {
    /// Unvalidated frontend URL to redirect to after token validation.
    #[serde(rename = "callbackURL")]
    pub callback_url: String,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum ResetPasswordCallbackError {
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    DatabaseError,
}

impl ResetPasswordCallbackError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin | Self::InvalidCallbackUrl => StatusCode::BAD_REQUEST,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for ResetPasswordCallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for ResetPasswordCallbackError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = RESET_PASSWORD_CALLBACK_PATH,
    operation_id = "resetPasswordCallback",
    tag = "Authentication",
    description = "Validates a password reset token and redirects to the callback URL.",
    params(
        ("token" = String, Path, description = "Password reset token."),
        ("callbackURL" = String, Query, description = "Frontend URL to redirect to after token validation.")
    ),
    responses(
        (status = 302, description = "Redirect to the callback URL with the validation result."),
        (status = 400, description = "Invalid request origin or callback URL.", body = ErrorResponse),
        (status = 500, description = "Database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.reset_password_callback", skip_all, err)]
pub async fn reset_password_callback<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    path: extract::Path<ResetPasswordCallbackPath>,
    query: extract::Query<ResetPasswordCallbackQuery>,
) -> Result<HttpResponse, ResetPasswordCallbackError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    let authr_cfg = authr_cfg.into_inner();

    // ----- Extract request parameters
    let verification_token = path.into_inner().token;
    let query = query.into_inner();

    // ----- Resolve callback URL
    let request_origin =
        get_request_origin(&req).ok_or(ResetPasswordCallbackError::InvalidRequestOrigin)?;

    let callback_url = resolve_callback_url(&authr_cfg, &request_origin, Some(&query.callback_url))
        .map_err(|_| ResetPasswordCallbackError::InvalidCallbackUrl)?
        .ok_or(ResetPasswordCallbackError::InvalidCallbackUrl)?;

    let mut redirect_url =
        Url::parse(&callback_url).map_err(|_| ResetPasswordCallbackError::InvalidCallbackUrl)?;

    // ----- Validate reset token
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{verification_token}");

    let valid = store
        .find_verification_by_identifier(&identifier)
        .await
        .map_err(|_| ResetPasswordCallbackError::DatabaseError)?
        .is_some_and(|verification| verification.expires_at > Utc::now());

    // ----- Build callback URL
    if valid {
        redirect_url
            .query_pairs_mut()
            .append_pair("token", &verification_token);
    } else {
        redirect_url
            .query_pairs_mut()
            .append_pair("error", "INVALID_TOKEN");
    }

    tracing::debug!(valid, "Password reset token validated");

    // ----- Redirect to callback
    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, redirect_url.as_str()))
        .finish())
}
