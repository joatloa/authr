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

pub const SIGN_IN_EMAIL_PATH: &str = "/sign-in/email";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInEmailRequest {
    /// Email address of the user.
    pub email: String,

    /// Password of the user.
    pub password: String,

    /// Whether the session should be remembered.
    ///
    /// Defaults to `true`.
    #[serde(default = "default_remember_me")]
    pub remember_me: bool,

    /// Unvalidated application URL to redirect to after signing in.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

fn default_remember_me() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SignInEmailResponse {
    pub token: Option<String>,
    pub user: User,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum SignInEmailError {
    FeatureDisabled,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    InvalidEmail,
    InvalidPassword,
    InvalidCredentials,
    PasswordVerificationFailed,
    EmailVerificationSenderMissing,
    VerificationEmailDeliveryFailed,
    EmailNotVerified,
    DatabaseError,
    SessionCreationFailed,
}

impl SignInEmailError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidEmail | Self::InvalidPassword | Self::InvalidCallbackUrl => {
                StatusCode::BAD_REQUEST
            }
            Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::EmailNotVerified => StatusCode::FORBIDDEN,
            Self::FeatureDisabled
            | Self::InvalidRequestOrigin
            | Self::PasswordVerificationFailed
            | Self::EmailVerificationSenderMissing
            | Self::DatabaseError
            | Self::SessionCreationFailed => StatusCode::INTERNAL_SERVER_ERROR,
            Self::VerificationEmailDeliveryFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for SignInEmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Email sign-in is disabled",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::InvalidEmail => "Invalid email address",
            Self::InvalidPassword => "Invalid password",
            Self::InvalidCredentials => "Invalid email or password",
            Self::PasswordVerificationFailed => "Password verification failed",
            Self::EmailVerificationSenderMissing => "Email verification sender is not configured",
            Self::VerificationEmailDeliveryFailed => "Verification email delivery failed",
            Self::EmailNotVerified => "Email address has not been verified",
            Self::DatabaseError => "Database operation failed",
            Self::SessionCreationFailed => "Failed to create session",
        };

        f.write_str(message)
    }
}

impl ToResponse for SignInEmailError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = SIGN_IN_EMAIL_PATH,
    operation_id = "signInEmail",
    tag = "Authentication",
    description = "Authenticate a user using an email address and password.",
    request_body = SignInEmailRequest,
    responses(
        (status = 200, description = "User successfully authenticated.", body = SignInEmailResponse),
        (status = 400, description = "The email, password, or callback URL is invalid.", body = ErrorResponse),
        (status = 401, description = "The supplied credentials are invalid.", body = ErrorResponse),
        (status = 403, description = "The email address has not been verified.", body = ErrorResponse),
        (status = 500, description = "Sign-in configuration, password verification, database, or session creation failed.", body = ErrorResponse),
        (status = 502, description = "Verification email delivery failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(
    name = "auth.sign_in_email",
    skip_all,
    fields(remember_me = body.remember_me),
    err
)]
pub async fn sign_in_email<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    argon2: extract::Data<Argon2<'static>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignInEmailRequest>,
) -> Result<HttpResponse, SignInEmailError>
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

    if !email_and_password_cfg.enabled {
        return Err(SignInEmailError::FeatureDisabled);
    }

    // ----- Callback URL
    let request_origin = get_request_origin(&req).ok_or(SignInEmailError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| SignInEmailError::InvalidCallbackUrl)?;

    // ----- Validate input
    let email = body.email.trim().to_lowercase();

    if !plugin_ctx.is_email_valid(&email) {
        tracing::debug!("Email sign-in rejected: invalid email");
        return Err(SignInEmailError::InvalidEmail);
    }

    if !plugin_ctx.is_password_valid(&body.password) {
        tracing::debug!("Email sign-in rejected: invalid password");
        return Err(SignInEmailError::InvalidPassword);
    }

    // ----- Find user
    let Some(user) = store
        .find_user_by_email(&email)
        .await
        .map_err(|_| SignInEmailError::DatabaseError)?
    else {
        if let Err(error) = crypto::hash_password(argon2, body.password.clone()).await {
            tracing::error!(error = %error, "Dummy password hashing failed");
        }

        tracing::debug!("Email sign-in failed: user not found");

        return Err(SignInEmailError::InvalidCredentials);
    };

    // ----- Find credential account
    let Some(credential) = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await
        .map_err(|_| SignInEmailError::DatabaseError)?
    else {
        if let Err(error) = crypto::hash_password(argon2, body.password.clone()).await {
            tracing::error!(error = %error, "Dummy password hashing failed");
        }

        tracing::debug!("Email sign-in failed: credential account not found");

        return Err(SignInEmailError::InvalidCredentials);
    };

    // ----- Verify password
    let Some(password_hash) = credential.password_hash else {
        if let Err(error) = crypto::hash_password(argon2, body.password.clone()).await {
            tracing::error!(error = %error, "Dummy password hashing failed");
        }

        tracing::debug!("Email sign-in failed: password hash not found");

        return Err(SignInEmailError::InvalidCredentials);
    };

    if !crypto::verify_password(argon2, body.password, password_hash)
        .await
        .map_err(|_| SignInEmailError::PasswordVerificationFailed)?
    {
        tracing::debug!("Email sign-in failed: password mismatch");
        return Err(SignInEmailError::InvalidCredentials);
    }

    // ----- Verify email
    if email_verification_cfg.enabled
        && email_and_password_cfg.require_email_verification
        && !user.email_verified
    {
        if email_verification_cfg.send_on_sign_in {
            let sender = email_verification_cfg
                .sender
                .as_ref()
                .ok_or(SignInEmailError::EmailVerificationSenderMissing)?;

            let token = generate_random_token();
            let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

            let verification_url = build_verify_email_url(
                &request_origin,
                &authr_cfg.base_path,
                &token,
                callback_url.as_deref(),
            )
            .map_err(|_| SignInEmailError::InvalidCallbackUrl)?;

            store
                .create_verification(Verification::new(
                    identifier.clone(),
                    user.id.to_string(),
                    Utc::now() + email_verification_cfg.expires_in,
                ))
                .await
                .map_err(|_| SignInEmailError::DatabaseError)?;

            if sender
                .send_verification(user.clone(), verification_url, token)
                .await
                .is_err()
            {
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await
                    .map_err(|_| SignInEmailError::DatabaseError)?;

                return Err(SignInEmailError::VerificationEmailDeliveryFailed);
            }
        }

        tracing::debug!(
            user_id = %user.id,
            "Email sign-in rejected: email not verified"
        );

        return Err(SignInEmailError::EmailNotVerified);
    }

    // ----- Create session
    let session = store
        .create_session(
            Session::new(user.id, ip_address, user_agent),
            session_lifetime(plugin_cfg, body.remember_me),
        )
        .await
        .map_err(|_| SignInEmailError::SessionCreationFailed)?;

    tracing::info!(
        user_id = %user.id,
        session_id = %session.id,
        "User signed in successfully"
    );

    // ----- Build Response
    Ok(HttpResponse::Ok()
        .cookie(build_session_cookie(&session))
        .json(SignInEmailResponse {
            token: Some(session.token),
            user,
        }))
}
