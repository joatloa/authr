use std::fmt;

use argon2::Argon2;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::{AuthrPool, crypto};

use super::VERIFICATION_PREFIX_RESET_PASSWORD;
use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
};

// -------------------- Constants --------------------

pub const RESET_PASSWORD_PATH: &str = "/reset-password";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetPasswordRequest {
    /// New password to set.
    pub new_password: String,

    /// Reset token, if supplied in the request body.
    pub token: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetPasswordQuery {
    /// Reset token, if supplied as a query parameter.
    pub token: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ResetPasswordResponse {
    pub status: bool,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum ResetPasswordError {
    FeatureDisabled,
    InvalidResetToken,
    InvalidPassword,
    InvalidVerificationToken,
    UserNotFound,
    CredentialAccountNotFound,
    PasswordHashingFailed,
    DatabaseError,
}

impl ResetPasswordError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::InvalidResetToken | Self::InvalidPassword | Self::InvalidVerificationToken => {
                StatusCode::BAD_REQUEST
            }
            Self::UserNotFound | Self::CredentialAccountNotFound => StatusCode::NOT_FOUND,
            Self::PasswordHashingFailed | Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for ResetPasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Password reset is disabled",
            Self::InvalidResetToken => "Invalid password reset token",
            Self::InvalidPassword => "Invalid password",
            Self::InvalidVerificationToken => "Invalid or expired verification token",
            Self::UserNotFound => "User not found",
            Self::CredentialAccountNotFound => "Credential account not found",
            Self::PasswordHashingFailed => "Password hashing failed",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for ResetPasswordError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = RESET_PASSWORD_PATH,
    operation_id = "resetPassword",
    tag = "Authentication",
    description = "Resets a user's password using a valid password reset token.",
    request_body = ResetPasswordRequest,
    params(
        ("token" = Option<String>, Query, description = "Password reset token, if not supplied in the request body.")
    ),
    responses(
        (status = 200, description = "Password successfully reset.", body = ResetPasswordResponse),
        (status = 400, description = "Invalid password or reset token.", body = ErrorResponse),
        (status = 403, description = "Password reset is disabled.", body = ErrorResponse),
        (status = 404, description = "User or credential account not found.", body = ErrorResponse),
        (status = 500, description = "Password hashing or database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.reset_password", skip_all, err)]
pub async fn reset_password<P>(
    store: extract::Data<AuthrPool<P>>,
    argon2: extract::Data<Argon2<'static>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: Option<extract::Query<ResetPasswordQuery>>,
    body: extract::Json<ResetPasswordRequest>,
) -> Result<HttpResponse, ResetPasswordError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    let config = &plugin_ctx.config;

    let body = body.into_inner();
    let query = query.map(|query| query.into_inner());

    // ----- Check feature availability
    let password_reset_cfg = &config.authentication.password_reset;
    let email_and_password_cfg = &config.authentication.email_and_password;

    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(ResetPasswordError::FeatureDisabled);
    }

    // ----- Retrieve reset token
    let token = body
        .token
        .or_else(|| query.and_then(|query| query.token))
        .ok_or(ResetPasswordError::InvalidResetToken)?;

    // ----- Validate password
    if !plugin_ctx.is_password_valid(&body.new_password) {
        return Err(ResetPasswordError::InvalidPassword);
    }

    // ----- Validate reset token
    let identifier = format!("{}{}", VERIFICATION_PREFIX_RESET_PASSWORD, token);

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await
        .map_err(|_| ResetPasswordError::DatabaseError)?
        .filter(|verification| verification.expires_at > Utc::now())
        .ok_or(ResetPasswordError::InvalidVerificationToken)?;

    // ----- Find user and credential account
    let user = store
        .find_user_by_id(&verification.value)
        .await
        .map_err(|_| ResetPasswordError::DatabaseError)?
        .ok_or(ResetPasswordError::UserNotFound)?;

    let mut credential = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await
        .map_err(|_| ResetPasswordError::DatabaseError)?
        .ok_or(ResetPasswordError::CredentialAccountNotFound)?;

    // ----- Hash new password
    let password_hash = crypto::hash_password(argon2.into_inner(), body.new_password)
        .await
        .map_err(|_| ResetPasswordError::PasswordHashingFailed)?;

    // ----- Consume reset token
    let consumed = store
        .consume_verification(&identifier)
        .await
        .map_err(|_| ResetPasswordError::DatabaseError)?;

    if consumed.is_none_or(|verification| verification.expires_at <= Utc::now()) {
        return Err(ResetPasswordError::InvalidVerificationToken);
    }

    // ----- Update password
    credential.password_hash = Some(password_hash);

    store
        .update_account(credential)
        .await
        .map_err(|_| ResetPasswordError::DatabaseError)?
        .ok_or(ResetPasswordError::CredentialAccountNotFound)?;

    // ----- Revoke user sessions
    if password_reset_cfg.revoke_sessions {
        store
            .delete_user_sessions(&user.id.to_string())
            .await
            .map_err(|_| ResetPasswordError::DatabaseError)?;
    }

    tracing::info!(
        revoke_sessions = password_reset_cfg.revoke_sessions,
        "Password reset completed"
    );
    tracing::info!("Password updated successfully");

    // ----- Build response
    Ok(HttpResponse::Ok().json(ResetPasswordResponse { status: true }))
}
