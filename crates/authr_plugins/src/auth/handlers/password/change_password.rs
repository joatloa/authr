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

pub const CHANGE_PASSWORD_PATH: &str = "/change-password";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePasswordRequest {
    /// New password to set.
    pub new_password: String,

    /// Current password of the user.
    pub current_password: String,

    /// Whether to revoke all other sessions while preserving the current session.
    #[serde(default)]
    pub revoke_other_sessions: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ChangePasswordResponse {
    pub status: bool,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum ChangePasswordError {
    FeatureDisabled,
    Unauthenticated,
    InvalidPassword,
    CredentialAccountNotFound,
    PasswordVerificationFailed,
    PasswordHashingFailed,
    DatabaseError,
}

impl ChangePasswordError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::InvalidPassword => StatusCode::BAD_REQUEST,
            Self::CredentialAccountNotFound => StatusCode::NOT_FOUND,
            Self::PasswordVerificationFailed | Self::PasswordHashingFailed => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for ChangePasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Change password is disabled",
            Self::Unauthenticated => "Authentication required",
            Self::InvalidPassword => "Invalid password",
            Self::CredentialAccountNotFound => "Credential account not found",
            Self::PasswordVerificationFailed => "Password verification failed",
            Self::PasswordHashingFailed => "Password hashing failed",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for ChangePasswordError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = CHANGE_PASSWORD_PATH,
    operation_id = "changePassword",
    tag = "Authentication",
    description = "Changes the authenticated user's password.",
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "Password successfully changed.", body = ChangePasswordResponse),
        (status = 400, description = "The new password is invalid.", body = ErrorResponse),
        (status = 401, description = "Authentication required.", body = ErrorResponse),
        (status = 403, description = "Change password is disabled.", body = ErrorResponse),
        (status = 404, description = "Credential account not found.", body = ErrorResponse),
        (status = 500, description = "Password operation or database failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.change_password", skip_all, err)]
pub async fn change_password<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    argon2: extract::Data<Argon2<'static>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<ChangePasswordRequest>,
) -> Result<HttpResponse, ChangePasswordError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let store = store.into_inner();
    let store = store.as_ref();

    let argon2 = argon2.into_inner();
    let plugin_cfg = &plugin_ctx.config;

    // ----- Check feature availability
    let email_and_password_cfg = &plugin_cfg.authentication.email_and_password;

    if !email_and_password_cfg.enabled {
        return Err(ChangePasswordError::FeatureDisabled);
    }

    // ----- Get authenticated user and session
    let (user_id, session_id) = {
        let extensions = req.extensions();

        let authenticated =
            get_authenticated_session(&extensions).ok_or(ChangePasswordError::Unauthenticated)?;

        (
            authenticated.user.id.to_string(),
            authenticated.session.id.to_string(),
        )
    };

    let body = body.into_inner();

    // ----- Validate new password
    if !plugin_ctx.is_password_valid(&body.new_password) {
        return Err(ChangePasswordError::InvalidPassword);
    }

    // ----- Find credential account
    let mut account = store
        .find_account_by_provider("credential", &user_id)
        .await
        .map_err(|_| ChangePasswordError::DatabaseError)?
        .ok_or(ChangePasswordError::CredentialAccountNotFound)?;

    // ----- Verify current password
    let password_hash = account
        .password_hash
        .as_deref()
        .ok_or(ChangePasswordError::CredentialAccountNotFound)?;

    if !crypto::verify_password(
        argon2.clone(),
        body.current_password,
        password_hash.to_owned(),
    )
    .await
    .map_err(|_| ChangePasswordError::PasswordVerificationFailed)?
    {
        return Err(ChangePasswordError::InvalidPassword);
    }

    // ----- Update password
    account.password_hash = Some(
        crypto::hash_password(argon2, body.new_password)
            .await
            .map_err(|_| ChangePasswordError::PasswordHashingFailed)?,
    );

    store
        .update_account(account)
        .await
        .map_err(|_| ChangePasswordError::DatabaseError)?
        .ok_or(ChangePasswordError::CredentialAccountNotFound)?;

    // ----- Revoke other sessions
    if body.revoke_other_sessions {
        store
            .delete_other_sessions(&user_id, &session_id)
            .await
            .map_err(|_| ChangePasswordError::DatabaseError)?;
    }

    tracing::info!(
        revoke_other_sessions = body.revoke_other_sessions,
        "Password changed successfully"
    );

    // ----- Build response
    Ok(HttpResponse::Ok().json(ChangePasswordResponse { status: true }))
}
