use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrPool, crypto::generate_random_token, middleware::get_request_origin,
};

use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    handlers::VERIFICATION_PREFIX_EMAIL,
    types::Verification,
    utils::{build_verify_email_url, resolve_callback_url},
};

// -------------------- Constants --------------------

pub const SEND_VERIFICATION_EMAIL_PATH: &str = "/send-verification-email";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendVerificationEmailRequest {
    pub email: String,

    /// Unvalidated URL to redirect to after successful verification.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SendVerificationEmailResponse {
    pub status: bool,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum SendVerificationEmailError {
    FeatureDisabled,
    EmailVerificationSenderMissing,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    InvalidEmail,
    DatabaseError,
    VerificationEmailDeliveryFailed,
}

impl SendVerificationEmailError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin | Self::InvalidCallbackUrl | Self::InvalidEmail => {
                StatusCode::BAD_REQUEST
            }
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::EmailVerificationSenderMissing | Self::DatabaseError => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::VerificationEmailDeliveryFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for SendVerificationEmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Email verification is disabled",
            Self::EmailVerificationSenderMissing => "Email verification sender is not configured",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::InvalidEmail => "Invalid email address",
            Self::DatabaseError => "Database operation failed",
            Self::VerificationEmailDeliveryFailed => "Verification email delivery failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for SendVerificationEmailError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = SEND_VERIFICATION_EMAIL_PATH,
    operation_id = "sendVerificationEmail",
    tag = "Email",
    description = "Send an email verification link to an unverified email address.",
    request_body = SendVerificationEmailRequest,
    responses(
        (status = 200, description = "Verification email request processed successfully.", body = SendVerificationEmailResponse),
        (status = 400, description = "The request origin, callback URL, or email address is invalid.", body = ErrorResponse),
        (status = 403, description = "Email verification is disabled.", body = ErrorResponse),
        (status = 500, description = "Verification sender configuration or database operation failed.", body = ErrorResponse),
        (status = 502, description = "Verification email delivery failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.send_verification_email", skip_all, err)]
pub async fn send_verification_email<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SendVerificationEmailRequest>,
) -> Result<HttpResponse, SendVerificationEmailError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let plugin_cfg = &plugin_ctx.config;
    let body = body.into_inner();

    // ----- Validate Feature Configuration
    let email_verification_cfg = &plugin_cfg.authentication.email_verification;

    if !email_verification_cfg.enabled {
        return Err(SendVerificationEmailError::FeatureDisabled);
    }

    let sender = email_verification_cfg
        .sender
        .as_ref()
        .ok_or(SendVerificationEmailError::EmailVerificationSenderMissing)?;

    // ----- Resolve Callback URL
    let request_origin =
        get_request_origin(&req).ok_or(SendVerificationEmailError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| SendVerificationEmailError::InvalidCallbackUrl)?;

    // ----- Validate Email
    let email = body.email.trim().to_lowercase();

    if !plugin_ctx.is_email_valid(&email) {
        tracing::debug!("Send email verification: invalid email");
        return Err(SendVerificationEmailError::InvalidEmail);
    }

    // ----- Retrieve User
    let Some(user) = store
        .find_user_by_email(&email)
        .await
        .map_err(|_| SendVerificationEmailError::DatabaseError)?
    else {
        tracing::debug!("Verification requested for an unknown email");

        return Ok(HttpResponse::Ok().json(SendVerificationEmailResponse { status: true }));
    };

    if user.email_verified {
        tracing::debug!("Verification requested for an already verified email");

        return Ok(HttpResponse::Ok().json(SendVerificationEmailResponse { status: true }));
    }

    // ----- Create Verification
    let token = generate_random_token();
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    let verification_url = build_verify_email_url(
        &request_origin,
        &authr_cfg.base_path,
        &token,
        callback_url.as_deref(),
    )
    .map_err(|_| SendVerificationEmailError::InvalidCallbackUrl)?;

    store
        .create_verification(Verification::new(
            identifier.clone(),
            user.id.to_string(),
            Utc::now() + email_verification_cfg.expires_in,
        ))
        .await
        .map_err(|_| SendVerificationEmailError::DatabaseError)?;

    // ----- Send Verification Email
    if let Err(error) = sender
        .send_verification(user, verification_url, token)
        .await
    {
        tracing::error!(error = %error, "Failed to send verification email");

        store
            .delete_verifications_by_identifier(&identifier)
            .await
            .map_err(|_| SendVerificationEmailError::DatabaseError)?;

        return Err(SendVerificationEmailError::VerificationEmailDeliveryFailed);
    }

    tracing::info!("Verification email sent successfully");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(SendVerificationEmailResponse { status: true }))
}
