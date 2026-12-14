use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};

use authr_core::{
    AuthrConfig, AuthrPool, crypto::generate_random_token, middleware::get_request_origin,
};
use utoipa::ToSchema;

use super::VERIFICATION_PREFIX_RESET_PASSWORD;
use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    types::Verification,
    utils::{build_password_reset_url, resolve_callback_url},
};

// -------------------- Constants --------------------

pub const REQUEST_PASSWORD_RESET_PATH: &str = "/request-password-reset";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestPasswordResetRequest {
    /// Email address of the user requesting a password reset.
    pub email: String,

    /// URL to redirect the user to after validating the reset token.
    pub redirect_to: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RequestPasswordResetResponse {
    pub status: bool,
    pub message: String,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum RequestPasswordResetError {
    FeatureDisabled,
    SenderMissing,
    InvalidEmail,
    InvalidRequestOrigin,
    InvalidRedirectUrl,
    DatabaseError,
    PasswordResetDeliveryFailed,
}

impl RequestPasswordResetError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::InvalidEmail | Self::InvalidRequestOrigin | Self::InvalidRedirectUrl => {
                StatusCode::BAD_REQUEST
            }
            Self::SenderMissing | Self::DatabaseError | Self::PasswordResetDeliveryFailed => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

impl fmt::Display for RequestPasswordResetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Password reset is disabled",
            Self::SenderMissing => "Password reset sender is not configured",
            Self::InvalidEmail => "Invalid email address",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidRedirectUrl => "Invalid redirect URL",
            Self::DatabaseError => "Database operation failed",
            Self::PasswordResetDeliveryFailed => "Failed to send password reset email",
        };

        f.write_str(message)
    }
}

impl ToResponse for RequestPasswordResetError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = REQUEST_PASSWORD_RESET_PATH,
    operation_id = "requestPasswordReset",
    tag = "Authentication",
    description = "Requests a password reset email for the supplied email address.",
    request_body = RequestPasswordResetRequest,
    responses(
        (status = 200, description = "Password reset request processed.", body = RequestPasswordResetResponse),
        (status = 400, description = "Invalid email address, request origin, or redirect URL.", body = ErrorResponse),
        (status = 403, description = "Password reset is disabled.", body = ErrorResponse),
        (status = 500, description = "Password reset sender, database, or email delivery failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.request_password_reset", skip_all, err)]
pub async fn request_password_reset<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<RequestPasswordResetRequest>,
) -> Result<HttpResponse, RequestPasswordResetError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    let plugin_cfg = &plugin_ctx.config;
    let authr_cfg = authr_cfg.into_inner();

    let body = body.into_inner();

    // ----- Check feature availability
    let email_and_password_cfg = &plugin_cfg.authentication.email_and_password;
    let password_reset_cfg = &plugin_cfg.authentication.password_reset;

    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(RequestPasswordResetError::FeatureDisabled);
    }

    let sender = password_reset_cfg
        .sender
        .as_ref()
        .ok_or(RequestPasswordResetError::SenderMissing)?;

    // ----- Validate email
    let email = body.email.trim().to_lowercase();

    if !plugin_ctx.is_email_valid(&email) {
        return Err(RequestPasswordResetError::InvalidEmail);
    }

    // ----- Resolve redirect URL
    let request_origin =
        get_request_origin(&req).ok_or(RequestPasswordResetError::InvalidRequestOrigin)?;

    let redirect_to =
        resolve_callback_url(&authr_cfg, &request_origin, body.redirect_to.as_deref())
            .map_err(|_| RequestPasswordResetError::InvalidRedirectUrl)?;

    // ----- Find user
    let Some(user) = store
        .find_user_by_email(&email)
        .await
        .map_err(|_| RequestPasswordResetError::DatabaseError)?
    else {
        // ----- Perform dummy lookup
        let _ = generate_random_token();

        store
            .find_verification_by_identifier("dummy-reset-password-token")
            .await
            .map_err(|_| RequestPasswordResetError::DatabaseError)?;

        tracing::info!("Password reset requested");

        return Ok(HttpResponse::Ok().json(RequestPasswordResetResponse {
            status: true,
            message: "If this email exists in our system, check your email for the reset link"
                .to_string(),
        }));
    };

    // ----- Create reset token and URL
    let token = generate_random_token();
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}");

    let reset_url = build_password_reset_url(
        &request_origin,
        &authr_cfg.base_path,
        &token,
        redirect_to.as_deref(),
    )
    .map_err(|_| RequestPasswordResetError::InvalidRedirectUrl)?;

    // ----- Store verification
    store
        .create_verification(Verification::new(
            identifier.clone(),
            user.id.to_string(),
            Utc::now() + password_reset_cfg.expires_in,
        ))
        .await
        .map_err(|_| RequestPasswordResetError::DatabaseError)?;

    // ----- Send reset email
    if let Err(error) = sender
        .send_reset_password(user, reset_url.to_string(), token)
        .await
    {
        tracing::error!(error = %error, "Failed to send password reset email");

        store
            .delete_verifications_by_identifier(&identifier)
            .await
            .map_err(|_| RequestPasswordResetError::DatabaseError)?;

        return Err(RequestPasswordResetError::PasswordResetDeliveryFailed);
    }

    tracing::info!("Password reset requested");

    // ----- Build response
    Ok(HttpResponse::Ok().json(RequestPasswordResetResponse {
        status: true,
        message: "If this email exists in our system, check your email for the reset link"
            .to_string(),
    }))
}
