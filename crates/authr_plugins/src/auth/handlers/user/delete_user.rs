use std::fmt;

use argon2::Argon2;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrPool,
    crypto::{self, generate_random_token},
    middleware::get_request_origin,
};

use super::VERIFICATION_PREFIX_DELETE_USER;
use crate::auth::{
    AuthPluginContext,
    cookies::build_removal_session_cookie,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    types::Verification,
    utils::get_authenticated_session,
    utils::{build_delete_user_url, resolve_callback_url},
};

// -------------------- Constants --------------------

pub const DELETE_USER_PATH: &str = "/delete-user";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserRequest {
    /// Current password, required when the user has a credential password.
    pub password: Option<String>,

    /// Optional URL to redirect to after successful deletion.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DeleteUserImmediateResponse {
    pub success: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DeleteUserResponse {
    pub success: bool,
    pub message: String,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum DeleteUserError {
    FeatureDisabled,
    Unauthenticated,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    InvalidCredentials,
    UserNotFound,
    DatabaseError,
    InvalidPassword,
    CredentialAccountNotFound,
    PasswordVerificationFailed,
    SessionNotFresh,
    VerificationEmailDeliveryFailed,
}

impl DeleteUserError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin | Self::InvalidCallbackUrl | Self::InvalidPassword => {
                StatusCode::BAD_REQUEST
            }
            Self::Unauthenticated | Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::FeatureDisabled | Self::SessionNotFresh => StatusCode::FORBIDDEN,
            Self::UserNotFound => StatusCode::NOT_FOUND,
            Self::CredentialAccountNotFound
            | Self::DatabaseError
            | Self::PasswordVerificationFailed => StatusCode::INTERNAL_SERVER_ERROR,
            Self::VerificationEmailDeliveryFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for DeleteUserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "User deletion is disabled",
            Self::Unauthenticated => "Authentication required",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::InvalidCredentials => "Invalid credentials",
            Self::UserNotFound => "User not found",
            Self::DatabaseError => "Database operation failed",
            Self::InvalidPassword => "Invalid password",
            Self::CredentialAccountNotFound => "Credential account not found",
            Self::PasswordVerificationFailed => "Password verification failed",
            Self::SessionNotFresh => "Session is not fresh",
            Self::VerificationEmailDeliveryFailed => "Verification email delivery failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for DeleteUserError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = DELETE_USER_PATH,
    operation_id = "deleteUser",
    tag = "Authentication",
    description = "Deletes the authenticated user's account, optionally requiring email verification.",
    request_body = DeleteUserRequest,
    responses(
        (status = 200, description = "Verification email sent.", body = DeleteUserResponse),
        (status = 200, description = "Account deleted successfully.", body = DeleteUserImmediateResponse),
        (status = 400, description = "Invalid request origin, callback URL, or password.", body = ErrorResponse),
        (status = 401, description = "Authentication or session credentials are invalid.", body = ErrorResponse),
        (status = 403, description = "User deletion is disabled or the session is not fresh.", body = ErrorResponse),
        (status = 404, description = "User not found.", body = ErrorResponse),
        (status = 500, description = "Database, credential lookup, or password verification failed.", body = ErrorResponse),
        (status = 502, description = "Verification email delivery failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.delete_user", skip_all, err)]
pub async fn delete_user<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    argon2: extract::Data<Argon2<'static>>,
    body: extract::Json<DeleteUserRequest>,
) -> Result<HttpResponse, DeleteUserError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let config = &plugin_ctx.config;
    let body = body.into_inner();

    // ----- Check feature availability
    let delete_user_cfg = &config.security.delete_user;

    if !delete_user_cfg.enabled {
        return Err(DeleteUserError::FeatureDisabled);
    }

    // ----- Get authenticated user and session token
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(DeleteUserError::Unauthenticated)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(DeleteUserError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| DeleteUserError::InvalidCallbackUrl)?;

    // ----- Validate session
    let session = store
        .find_session_by_token(&session_token)
        .await
        .map_err(|_| DeleteUserError::DatabaseError)?
        .ok_or(DeleteUserError::InvalidCredentials)?;

    if session.expires_at <= Utc::now() || session.user_id.to_string() != user_id {
        return Err(DeleteUserError::InvalidCredentials);
    }

    // ----- Load user
    let user = store
        .find_user_by_id(&user_id)
        .await
        .map_err(|_| DeleteUserError::DatabaseError)?
        .ok_or(DeleteUserError::UserNotFound)?;

    // ----- Verify password or session freshness
    if let Some(password) = body.password.as_deref() {
        let credential = store
            .find_account_by_provider("credential", &user_id)
            .await
            .map_err(|_| DeleteUserError::DatabaseError)?;

        if password.chars().count() > config.authentication.email_and_password.max_password_length {
            return Err(DeleteUserError::InvalidPassword);
        }

        let password_hash = credential
            .as_ref()
            .and_then(|account| account.password_hash.as_deref())
            .ok_or(DeleteUserError::CredentialAccountNotFound)?;

        if !crypto::verify_password(
            argon2.into_inner(),
            password.to_owned(),
            password_hash.to_owned(),
        )
        .await
        .map_err(|_| DeleteUserError::PasswordVerificationFailed)?
        {
            return Err(DeleteUserError::InvalidPassword);
        }
    } else {
        let fresh_age = config.security.session.fresh_age;

        if fresh_age > Duration::zero() && Utc::now() >= session.created_at + fresh_age {
            return Err(DeleteUserError::SessionNotFresh);
        }
    }

    // ----- Send verification email or delete account
    let verification_email_sent = if let Some(sender) = delete_user_cfg.sender.as_ref() {
        // ----- Create verification token
        let token = generate_random_token();
        let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{token}");

        let expires_at = Utc::now() + delete_user_cfg.token_expires_in;

        let verification = Verification::new(identifier.clone(), user_id.to_string(), expires_at);

        // ----- Build delete URL
        let delete_user_url = build_delete_user_url(
            &request_origin,
            &authr_cfg.base_path,
            &token,
            callback_url.as_deref(),
        )
        .map_err(|_| DeleteUserError::InvalidCallbackUrl)?;

        // ----- Store verification
        store
            .create_verification(verification)
            .await
            .map_err(|_| DeleteUserError::DatabaseError)?;

        // ----- Send verification email
        if let Err(error) = sender
            .send_delete_account_verification(user.clone(), delete_user_url.to_string(), token)
            .await
        {
            tracing::error!(
                error = %error,
                user_id = %user_id,
                "Failed to send account deletion verification email"
            );

            store
                .delete_verifications_by_identifier(&identifier)
                .await
                .map_err(|_| DeleteUserError::DatabaseError)?;

            return Err(DeleteUserError::VerificationEmailDeliveryFailed);
        }

        tracing::info!(user_id = %user.id, "Account deletion verification email sent");
        true
    } else {
        // ----- Delete account
        let deleted = store
            .delete_user_by_id(&user_id)
            .await
            .map_err(|_| DeleteUserError::DatabaseError)?;

        if !deleted {
            return Err(DeleteUserError::UserNotFound);
        }

        false
    };

    // ----- Build response
    if verification_email_sent {
        Ok(HttpResponse::Ok().json(DeleteUserResponse {
            success: true,
            message: "Verification email sent".to_owned(),
        }))
    } else {
        Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(DeleteUserImmediateResponse { success: true }))
    }
}
