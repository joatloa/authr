use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract};

use authr_core::{
    AuthrDatabase, GlobalContext, crypto::generate_random_token, middleware::get_request_origin,
};
use utoipa::ToSchema;

use crate::auth::{
    AuthPluginContext,
    cookies::build_session_cookie,
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    types::{Session, User, Verification},
    utils::{build_verify_email_url, request_metadata, resolve_callback_url, session_lifetime},
};

const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";

#[derive(Debug, Serialize, ToSchema)]
pub struct EmailAuthResponse {
    pub token: Option<String>,
    pub user: User,
}

// -------------------- Sign Up --------------------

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

#[utoipa::path(
    post,
    path = "/sign-up/email",
    operation_id = "signUpEmail",
    tag = "Authentication",
    description = "Register a new user using an email address and password.",
    request_body = SignUpRequest,
    responses(
        (status = 200, description = "Registration completed.", body = EmailAuthResponse)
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
pub async fn sign_up<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignUpRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let body = body.into_inner();

    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    // ----- Request metadata
    let (ip_address, user_agent) = request_metadata(&req);

    // ----- Configuration
    let email_and_password_cfg = &config.authentication.email_and_password;
    let email_verification_cfg = &config.authentication.email_verification;

    if !email_and_password_cfg.enabled || email_and_password_cfg.disable_sign_up {
        return Err(ServerError::FeatureDisabled("Sign up").into());
    }

    // ----- Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        body.callback_url.as_deref(),
    )?;

    // ----- Validate input
    let email = body.email.trim().to_lowercase();
    let name = body.name.trim().to_owned();

    if !plugin_ctx.is_email_valid(&email) {
        tracing::debug!("Registration rejected: invalid email");
        return Err(ServerError::InvalidEmail.into());
    }
    if !plugin_ctx.is_password_valid(&body.password) {
        tracing::debug!("Registration rejected: invalid password");
        return Err(ServerError::InvalidPassword.into());
    }
    if !plugin_ctx.is_name_valid(&name) {
        tracing::debug!("Registration rejected: invalid name");
        return Err(ServerError::InvalidName.into());
    }

    // ----- Check for existing user
    let require_email_verification =
        email_verification_cfg.enabled && email_and_password_cfg.require_email_verification;

    let generic_duplicate = require_email_verification || !email_and_password_cfg.auto_sign_in;

    if store.find_user_by_email(&email).await?.is_some() {
        tracing::debug!("Registration attempted with an existing email");

        if !generic_duplicate {
            return Err(ServerError::UserAlreadyExists.into());
        }

        global_ctx
            .hash_password(body.password.clone())
            .await
            .map_err(|_| ServerError::PasswordHashingFailed)?;

        let user = User::new(name, email, false, body.image);

        return Ok(HttpResponse::Ok().json(EmailAuthResponse {
            token: None,
            user: user,
        }));
    }

    // ----- Create user
    let password_hash = global_ctx
        .hash_password(body.password)
        .await
        .map_err(|_| ServerError::PasswordHashingFailed)?;

    let user = store
        .create_user_with_credential(User::new(name, email, false, body.image), password_hash)
        .await?;

    tracing::info!(user_id = %user.id, "User registered successfully");

    // ----- Send verification email
    if require_email_verification {
        if email_verification_cfg.send_on_sign_up {
            let sender = email_verification_cfg
                .sender
                .as_ref()
                .ok_or(ServerError::EmailVerificationSenderMissing)?;

            let token = generate_random_token();
            let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

            let verification_url = build_verify_email_url(
                &request_origin,
                &global_ctx.config.base_path,
                &token,
                callback_url.as_deref(),
            )?;

            store
                .create_verification(Verification::new(
                    identifier.clone(),
                    user.id.to_string(),
                    Utc::now() + email_verification_cfg.expires_in,
                ))
                .await?;

            if sender
                .send_verification(user.clone(), verification_url, token)
                .await
                .is_err()
            {
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await?;
                return Err(ServerError::VerificationEmailDeliveryFailed.into());
            }
        }

        tracing::info!(user_id = %user.id, "Registration completed; email verification required");

        return Ok(HttpResponse::Ok().json(EmailAuthResponse {
            token: None,
            user: user,
        }));
    }

    // ----- Create session
    if !email_and_password_cfg.auto_sign_in {
        tracing::info!(user_id = %user.id, "Registration completed without automatic sign-in");

        return Ok(HttpResponse::Ok().json(EmailAuthResponse {
            token: None,
            user: user,
        }));
    }

    let session = store
        .create_session(
            Session::new(user.id, ip_address, user_agent),
            session_lifetime(
                plugin_ctx.config.security.session.expires_in,
                body.remember_me,
            ),
        )
        .await?;

    tracing::info!(user_id = %user.id, session_id = %session.id, "Registration completed");

    // ----- Build response
    Ok(HttpResponse::Ok()
        .cookie(build_session_cookie(&session))
        .json(EmailAuthResponse {
            token: Some(session.token),
            user: user,
        }))
}

// -------------------- Sign In --------------------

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

/// Returns the default value for `remember_me` during sign-in.
fn default_remember_me() -> bool {
    true
}

#[utoipa::path(
    post,
    path = "/sign-in/email",
    operation_id = "signInEmail",
    tag = "Authentication",
    description = "Authenticate a user using an email address and password.",
    request_body = SignInEmailRequest,
    responses(
        (status = 200, description = "User successfully authenticated.", body = EmailAuthResponse)
    )
)]
#[tracing::instrument(
    name = "auth.sign_in_email",
    skip_all,
    fields(remember_me = body.remember_me),
    err
)]
pub async fn sign_in_email<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignInEmailRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let body = body.into_inner();

    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    // ----- Request metadata
    let (ip_address, user_agent) = request_metadata(&req);

    // ----- Configuration
    let email_and_password_cfg = &config.authentication.email_and_password;
    let email_verification_cfg = &config.authentication.email_verification;

    if !email_and_password_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Sign in").into());
    }

    // ----- Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        body.callback_url.as_deref(),
    )?;

    // ----- Validate input
    let email = body.email.trim().to_lowercase();

    if !plugin_ctx.is_email_valid(&email) {
        tracing::debug!("Email sign-in rejected: invalid email");

        return Err(ServerError::InvalidEmail.into());
    }
    if !plugin_ctx.is_password_valid(&body.password) {
        tracing::debug!("Email sign-in rejected: invalid password");

        return Err(ServerError::InvalidPassword.into());
    }

    // ----- Find user
    let Some(user) = store.find_user_by_email(&email).await? else {
        if let Err(error) = global_ctx.hash_password(body.password.clone()).await {
            tracing::error!(error = %error, "Dummy password hashing failed");
        }

        tracing::debug!("Email sign-in failed: user not found");

        return Err(ServerError::InvalidCredentials.into());
    };

    // ----- Find credential account
    let Some(credential) = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
    else {
        if let Err(error) = global_ctx.hash_password(body.password.clone()).await {
            tracing::error!(error = %error, "Dummy password hashing failed");
        }

        tracing::debug!("Email sign-in failed: credential account not found");

        return Err(ServerError::InvalidCredentials.into());
    };

    // ----- Verify password
    let Some(password_hash) = credential.password_hash else {
        if let Err(error) = global_ctx.hash_password(body.password.clone()).await {
            tracing::error!(error = %error, "Dummy password hashing failed");
        }

        tracing::debug!("Email sign-in failed: password hash not found");

        return Err(ServerError::InvalidCredentials.into());
    };
    if !global_ctx
        .verify_password(body.password, password_hash)
        .await
        .map_err(|_| ServerError::PasswordVerificationFailed)?
    {
        tracing::debug!("Email sign-in failed: password mismatch");

        return Err(ServerError::InvalidCredentials.into());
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
                .ok_or(ServerError::EmailVerificationSenderMissing)?;

            let token = generate_random_token();
            let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

            let verification_url = build_verify_email_url(
                &request_origin,
                &global_ctx.config.base_path,
                &token,
                callback_url.as_deref(),
            )?;

            store
                .create_verification(Verification::new(
                    identifier.clone(),
                    user.id.to_string(),
                    Utc::now() + email_verification_cfg.expires_in,
                ))
                .await?;

            if sender
                .send_verification(user.clone(), verification_url, token)
                .await
                .is_err()
            {
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await?;
                return Err(ServerError::VerificationEmailDeliveryFailed.into());
            }
        }

        tracing::debug!(user_id = %user.id, "Email sign-in rejected: email not verified");

        return Err(ServerError::EmailNotVerified.into());
    }

    // ----- Create session
    let session = store
        .create_session(
            Session::new(user.id, ip_address, user_agent),
            session_lifetime(
                plugin_ctx.config.security.session.expires_in,
                body.remember_me,
            ),
        )
        .await?;

    tracing::info!(user_id = %user.id, session_id = %session.id, "User signed in successfully");

    // ----- Build response
    Ok(HttpResponse::Ok()
        .cookie(build_session_cookie(&session))
        .json(EmailAuthResponse {
            token: Some(session.token),
            user: user,
        }))
}
