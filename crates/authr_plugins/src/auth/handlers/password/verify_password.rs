use std::fmt;

use argon2::Argon2;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::{AuthrPool, crypto};

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    utils::get_authenticated_session,
};

// -------------------- Constants --------------------

pub const VERIFY_PASSWORD_PATH: &str = "/verify-password";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct VerifyPasswordResponse {
    pub status: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyPasswordRequest {
    /// Current password to verify.
    pub password: String,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum VerifyPasswordError {
    FeatureDisabled,
    Unauthenticated,
    DatabaseError,
    InvalidCredentials,
    PasswordVerificationFailed,
    InvalidPassword,
}

impl VerifyPasswordError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::InvalidCredentials | Self::InvalidPassword => StatusCode::BAD_REQUEST,
            Self::DatabaseError | Self::PasswordVerificationFailed => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

impl fmt::Display for VerifyPasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Verify password is disabled",
            Self::Unauthenticated => "Unauthenticated",
            Self::DatabaseError => "Database operation failed",
            Self::InvalidCredentials => "Invalid credentials",
            Self::PasswordVerificationFailed => "Password verification failed",
            Self::InvalidPassword => "Invalid password",
        };

        f.write_str(message)
    }
}

impl ToResponse for VerifyPasswordError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = VERIFY_PASSWORD_PATH,
    operation_id = "verifyPassword",
    tag = "Authentication",
    description = "Verifies the authenticated user's current password.",
    request_body = VerifyPasswordRequest,
    responses(
        (status = 200, description = "Password successfully verified.", body = VerifyPasswordResponse),
        (status = 400, description = "Invalid credentials or password.", body = ErrorResponse),
        (status = 401, description = "Authentication required.", body = ErrorResponse),
        (status = 403, description = "Password authentication is disabled.", body = ErrorResponse),
        (status = 500, description = "Database or password verification failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.verify_password", skip_all)]
pub async fn verify_password<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    argon2: extract::Data<Argon2<'static>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<VerifyPasswordRequest>,
) -> Result<HttpResponse, VerifyPasswordError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    let argon2 = argon2.into_inner();
    let plugin_ctx = plugin_ctx.into_inner();
    let plugin_cfg = &plugin_ctx.config;

    // ----- Check feature availability
    let email_and_password_cfg = &plugin_cfg.authentication.email_and_password;
    if !email_and_password_cfg.enabled {
        return Err(VerifyPasswordError::FeatureDisabled);
    }

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(VerifyPasswordError::Unauthenticated)?;

        authenticated.user.id.to_string()
    };

    let body = body.into_inner();

    // ----- Find credential account
    let account = store
        .find_account_by_provider("credential", &user_id)
        .await
        .map_err(|_| VerifyPasswordError::DatabaseError)?
        .ok_or(VerifyPasswordError::InvalidCredentials)?;

    // ----- Verify password
    let password_hash = account
        .password_hash
        .ok_or(VerifyPasswordError::InvalidCredentials)?;

    if !crypto::verify_password(argon2, body.password, password_hash)
        .await
        .map_err(|_| VerifyPasswordError::PasswordVerificationFailed)?
    {
        return Err(VerifyPasswordError::InvalidPassword);
    }

    tracing::debug!("Password verified successfully");

    // ----- Build response
    Ok(HttpResponse::Ok().json(VerifyPasswordResponse { status: true }))
}
