use std::fmt;

use argon2::Argon2;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;
use uuid::Uuid;

use authr_core::{AuthrPool, crypto};

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    types::Account, utils::get_authenticated_session,
};

// -------------------- Constants --------------------

pub const SET_PASSWORD_PATH: &str = "/set-password";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SetPasswordResponse {
    pub status: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPasswordRequest {
    /// New password to set.
    pub new_password: String,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum SetPasswordError {
    FeatureDisabled,
    Unauthenticated,
    InvalidPassword,
    DatabaseError,
    PasswordAlreadySet,
    PasswordHashingFailed,
    CredentialAccountNotFound,
    InvalidCredentials,
}

impl SetPasswordError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::InvalidPassword | Self::InvalidCredentials => StatusCode::BAD_REQUEST,
            Self::CredentialAccountNotFound => StatusCode::NOT_FOUND,
            Self::DatabaseError | Self::PasswordAlreadySet | Self::PasswordHashingFailed => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

impl fmt::Display for SetPasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Verify password is disabled",
            Self::Unauthenticated => "Unauthenticated",
            Self::InvalidPassword => "Invalid password",
            Self::DatabaseError => "Database operation failed",
            Self::PasswordAlreadySet => "Password already set",
            Self::PasswordHashingFailed => "Password hashing failed",
            Self::CredentialAccountNotFound => "Credential account not found",
            Self::InvalidCredentials => "Invalid credentials",
        };

        f.write_str(message)
    }
}

impl ToResponse for SetPasswordError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = "/set-password",
    operation_id = "setPassword",
    tag = "Authentication",
    description = "Sets a password for an authenticated user who does not already have one.",
    request_body = SetPasswordRequest,
    responses(
        (status = 200, description = "Password successfully set.", body = SetPasswordResponse),
        (status = 400, description = "Invalid password or credentials.", body = ErrorResponse),
        (status = 401, description = "Authentication required.", body = ErrorResponse),
        (status = 403, description = "Password authentication is disabled.", body = ErrorResponse),
        (status = 404, description = "Credential account not found.", body = ErrorResponse),
        (status = 500, description = "Password is already set or an internal operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.set_password", skip_all)]
pub async fn set_password<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    argon2: extract::Data<Argon2<'static>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SetPasswordRequest>,
) -> Result<HttpResponse, SetPasswordError>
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
        return Err(SetPasswordError::FeatureDisabled);
    }

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(SetPasswordError::Unauthenticated)?;

        authenticated.user.id.to_string()
    };

    let body = body.into_inner();

    // ----- Validate new password
    if !plugin_ctx.is_password_valid(&body.new_password) {
        return Err(SetPasswordError::InvalidPassword);
    }

    // ----- Find existing credential account
    let account = store
        .find_account_by_provider("credential", &user_id)
        .await
        .map_err(|_| SetPasswordError::DatabaseError)?;

    if account
        .as_ref()
        .is_some_and(|account| account.password_hash.is_some())
    {
        return Err(SetPasswordError::PasswordAlreadySet);
    }

    // ----- Hash new password
    let password_hash = crypto::hash_password(argon2, body.new_password)
        .await
        .map_err(|_| SetPasswordError::PasswordHashingFailed)?;

    // ----- Create or update credential account
    match account {
        Some(mut account) => {
            account.password_hash = Some(password_hash);
            store
                .update_account(account)
                .await
                .map_err(|_| SetPasswordError::DatabaseError)?
                .ok_or(SetPasswordError::CredentialAccountNotFound)?;
        }
        None => {
            let user_id =
                Uuid::parse_str(&user_id).map_err(|_| SetPasswordError::InvalidCredentials)?;

            store
                .create_account(Account::new_credential(user_id, password_hash))
                .await
                .map_err(|_| SetPasswordError::DatabaseError)?;
        }
    }

    tracing::info!("Password set successfully");

    // ----- Build response
    Ok(HttpResponse::Ok().json(SetPasswordResponse { status: true }))
}
