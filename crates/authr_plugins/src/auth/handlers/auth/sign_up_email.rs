use std::fmt;

use argon2::Argon2;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrPool,
    crypto::{self, generate_random_token},
    middleware::get_request_origin,
};

use super::VERIFICATION_PREFIX_EMAIL;
use crate::auth::{
    AuthPluginContext,
    cookies::build_session_cookie,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    types::{Session, User, Verification},
    utils::{build_verify_email_url, request_metadata, resolve_callback_url, session_lifetime},
};

// -------------------- Constants --------------------

pub const SIGN_UP_EMAIL_PATH: &str = "/sign-up/email";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SignUpEmailResponse {
    pub token: Option<String>,
    pub user: User,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignUpRequest {
    /// Email address of the user.
    pub email: String,

    /// Password of the user.
    pub password: String,

    /// Name of the user.
    pub name: String,

    /// Profile image URL of the user.
    pub image: Option<String>,

    /// Whether the session should be remembered.
    ///
    /// Defaults to `false`.
    #[serde(default)]
    pub remember_me: bool,

    /// Unvalidated application URL to redirect to after email verification.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum SignUpError {
    FeatureDisabled,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    InvalidEmail,
    InvalidPassword,
    InvalidName,
    UserAlreadyExists,
    PasswordHashingFailed,
    DatabaseError,
    EmailVerificationSenderMissing,
    VerificationEmailDeliveryFailed,
    SessionCreationFailed,
}

impl SignUpError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin
            | Self::InvalidCallbackUrl
            | Self::InvalidEmail
            | Self::InvalidPassword
            | Self::InvalidName => StatusCode::BAD_REQUEST,
            Self::UserAlreadyExists => StatusCode::CONFLICT,
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::PasswordHashingFailed
            | Self::DatabaseError
            | Self::EmailVerificationSenderMissing
            | Self::SessionCreationFailed => StatusCode::INTERNAL_SERVER_ERROR,
            Self::VerificationEmailDeliveryFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for SignUpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Email sign-up is disabled",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::InvalidEmail => "Invalid email address",
            Self::InvalidPassword => "Invalid password",
            Self::InvalidName => "Invalid name",
            Self::UserAlreadyExists => "User already exists",
            Self::PasswordHashingFailed => "Password hashing failed",
            Self::DatabaseError => "Database operation failed",
            Self::EmailVerificationSenderMissing => "Email verification sender is not configured",
            Self::VerificationEmailDeliveryFailed => "Verification email delivery failed",
            Self::SessionCreationFailed => "Failed to create session",
        };

        f.write_str(message)
    }
}

impl ToResponse for SignUpError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = SIGN_UP_EMAIL_PATH,
    operation_id = "signUpEmail",
    tag = "Authentication",
    description = "Register a new user using an email address and password.",
    request_body = SignUpRequest,
    responses(
        (status = 200, description = "Registration completed.", body = SignUpEmailResponse),
        (status = 400, description = "The request origin, callback URL, email, password, or name is invalid.", body = ErrorResponse),
        (status = 403, description = "Email sign-up is disabled.", body = ErrorResponse),
        (status = 409, description = "A user with this email address already exists.", body = ErrorResponse),
        (status = 500, description = "Password hashing, database, verification configuration, or session creation failed.", body = ErrorResponse),
        (status = 502, description = "Verification email delivery failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(
    name = "auth.sign_up",
    skip_all,
    fields(
        remember_me = body.remember_me,
        auto_sign_in = plugin_ctx.config.authentication.email_and_password.auto_sign_in
    ),
    err
)]
pub async fn sign_up_email<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    argon2: extract::Data<Argon2<'static>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignUpRequest>,
) -> Result<HttpResponse, SignUpError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let body = body.into_inner();
    let argon2 = argon2.into_inner();
    let plugin_cfg = &plugin_ctx.config;

    // ----- Request metadata
    let (ip_address, user_agent) = request_metadata(&req);

    // ----- Configuration
    let email_and_password_cfg = &plugin_cfg.authentication.email_and_password;
    let email_verification_cfg = &plugin_cfg.authentication.email_verification;

    if !email_and_password_cfg.enabled || email_and_password_cfg.disable_sign_up {
        return Err(SignUpError::FeatureDisabled);
    }

    // ----- Callback URL
    let request_origin = get_request_origin(&req).ok_or(SignUpError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| SignUpError::InvalidCallbackUrl)?;

    // ----- Validate input
    let email = body.email.trim().to_lowercase();
    let name = body.name.trim().to_owned();

    if !plugin_ctx.is_email_valid(&email) {
        tracing::debug!("Registration rejected: invalid email");
        return Err(SignUpError::InvalidEmail);
    }

    if !plugin_ctx.is_password_valid(&body.password) {
        tracing::debug!("Registration rejected: invalid password");
        return Err(SignUpError::InvalidPassword);
    }

    if !plugin_ctx.is_name_valid(&name) {
        tracing::debug!("Registration rejected: invalid name");
        return Err(SignUpError::InvalidName);
    }

    // ----- Check for existing user
    let require_email_verification =
        email_verification_cfg.enabled && email_and_password_cfg.require_email_verification;

    let generic_duplicate = require_email_verification || !email_and_password_cfg.auto_sign_in;

    if store
        .find_user_by_email(&email)
        .await
        .map_err(|_| SignUpError::DatabaseError)?
        .is_some()
    {
        tracing::debug!("Registration attempted with an existing email");

        if !generic_duplicate {
            return Err(SignUpError::UserAlreadyExists);
        }

        crypto::hash_password(argon2.clone(), body.password.clone())
            .await
            .map_err(|_| SignUpError::PasswordHashingFailed)?;

        let user = User::new(name, email, false, body.image);

        return Ok(HttpResponse::Ok().json(SignUpEmailResponse { token: None, user }));
    }

    // ----- Create user
    let password_hash = crypto::hash_password(argon2.clone(), body.password)
        .await
        .map_err(|_| SignUpError::PasswordHashingFailed)?;

    let user = store
        .create_user_with_credential(User::new(name, email, false, body.image), password_hash)
        .await
        .map_err(|_| SignUpError::DatabaseError)?;

    tracing::info!(user_id = %user.id, "User registered successfully");

    // ----- Send verification email
    if require_email_verification {
        if email_verification_cfg.send_on_sign_up {
            let sender = email_verification_cfg
                .sender
                .as_ref()
                .ok_or(SignUpError::EmailVerificationSenderMissing)?;

            let token = generate_random_token();
            let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

            let verification_url = build_verify_email_url(
                &request_origin,
                &authr_cfg.base_path,
                &token,
                callback_url.as_deref(),
            )
            .map_err(|_| SignUpError::InvalidCallbackUrl)?;

            store
                .create_verification(Verification::new(
                    identifier.clone(),
                    user.id.to_string(),
                    Utc::now() + email_verification_cfg.expires_in,
                ))
                .await
                .map_err(|_| SignUpError::DatabaseError)?;

            if sender
                .send_verification(user.clone(), verification_url, token)
                .await
                .is_err()
            {
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await
                    .map_err(|_| SignUpError::DatabaseError)?;

                return Err(SignUpError::VerificationEmailDeliveryFailed);
            }
        }

        tracing::info!(
            user_id = %user.id,
            "Registration completed; email verification required"
        );

        return Ok(HttpResponse::Ok().json(SignUpEmailResponse { token: None, user }));
    }

    // ----- Create session
    if !email_and_password_cfg.auto_sign_in {
        tracing::info!(
            user_id = %user.id,
            "Registration completed without automatic sign-in"
        );

        return Ok(HttpResponse::Ok().json(SignUpEmailResponse { token: None, user }));
    }

    let session = store
        .create_session(
            Session::new(user.id, ip_address, user_agent),
            session_lifetime(plugin_cfg, body.remember_me),
        )
        .await
        .map_err(|_| SignUpError::SessionCreationFailed)?;

    tracing::info!(
        user_id = %user.id,
        session_id = %session.id,
        "Registration completed"
    );

    // ----- Build Response
    Ok(HttpResponse::Ok()
        .cookie(build_session_cookie(&session))
        .json(SignUpEmailResponse {
            token: Some(session.token),
            user,
        }))
}
