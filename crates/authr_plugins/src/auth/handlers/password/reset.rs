use chrono::Utc;
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract, header};
use url::Url;

use authr_core::{
    AuthrDatabase, GlobalContext, crypto::generate_random_token, middleware::get_request_origin,
};
use utoipa::ToSchema;

use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    types::Verification,
    utils::{build_password_reset_url, resolve_callback_url},
};

const VERIFICATION_PREFIX_RESET_PASSWORD: &str = "reset-password:";

// -------------------- Request Password Reset --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestPasswordReset {
    /// Email address of the user requesting a password reset.
    pub email: String,

    /// URL to redirect the user to after validating the reset token.
    pub redirect_to: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ResetPasswordPath {
    token: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RequestPasswordResetResponse {
    pub status: bool,
    pub message: String,
}

#[utoipa::path(
    post,
    path = "/request-password-reset",
    operation_id = "requestPasswordReset",
    tag = "Authentication",
    description = "Requests a password reset email for the supplied email address.",
    request_body = RequestPasswordReset,
    responses(
        (status = 200, description = "Password reset request processed.", body = RequestPasswordResetResponse)
    )
)]
#[tracing::instrument(name = "auth.request_password_reset", skip_all)]
/// Creates a reset token and passes the reset link to the configured sender.
pub async fn request_password_reset<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<RequestPasswordReset>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    let body = body.into_inner();

    // ----- Check feature availability
    let email_and_password_cfg = &config.authentication.email_and_password;
    let password_reset_cfg = &config.authentication.password_reset;
    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Reset password").into());
    }

    let sender = password_reset_cfg
        .sender
        .as_ref()
        .ok_or(ServerError::PasswordResetSenderMissing)?;

    // ----- Validate email
    let email = body.email.trim().to_lowercase();
    if !plugin_ctx.is_email_valid(&email) {
        return Err(ServerError::InvalidEmail.into());
    }

    // ----- Resolve redirect URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let redirect_to = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        body.redirect_to.as_deref(),
    )?;

    // ----- Find user
    let Some(user) = store.find_user_by_email(&email).await? else {
        // ----- Perform dummy lookup
        let _ = generate_random_token();
        store
            .find_verification_by_identifier("dummy-reset-password-token")
            .await?;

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
        &global_ctx.config.base_path,
        &token,
        redirect_to.as_deref(),
    )?;

    // ----- Store verification
    store
        .create_verification(Verification::new(
            identifier.clone(),
            user.id.to_string(),
            Utc::now() + password_reset_cfg.expires_in,
        ))
        .await?;

    // ----- Send reset email
    if let Err(error) = sender
        .send_reset_password(user, reset_url.to_string(), token)
        .await
    {
        tracing::error!(error = %error, "Failed to send password reset email");

        store
            .delete_verifications_by_identifier(&identifier)
            .await?;

        return Err(ServerError::PasswordResetDeliveryFailed(error).into());
    }
    tracing::info!("Password reset requested");

    // ----- Build response
    Ok(HttpResponse::Ok().json(RequestPasswordResetResponse {
        status: true,
        message: "If this email exists in our system, check your email for the reset link"
            .to_string(),
    }))
}

// -------------------- Reset Password Callback --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallbackQuery {
    /// Unvalidated frontend URL to redirect to after token validation.
    #[serde(rename = "callbackURL")]
    pub callback_url: String,
}

#[utoipa::path(
    get,
    path = "/reset-password/{token}",
    operation_id = "resetPasswordCallback",
    tag = "Authentication",
    description = "Validates a password reset token and redirects to the callback URL.",
    params(
        ("token" = String, Path, description = "Password reset token."),
        ("callbackURL" = String, Query, description = "Frontend URL to redirect to after token validation.")
    ),
    responses(
        (status = 302, description = "Redirect to the callback URL with the validation result.")
    )
)]
#[tracing::instrument(name = "auth.reset_password_callback", skip_all)]
/// Validates a reset token and redirects to the supplied callback URL.
pub async fn reset_password_callback<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    path: extract::Path<ResetPasswordPath>,
    query: extract::Query<CallbackQuery>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    // ----- Extract request parameters
    let verification_token = path.into_inner().token;
    let query = query.into_inner();

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        Some(&query.callback_url),
    )?
    .ok_or(ServerError::InvalidCallbackUrl)?;

    let mut redirect_url =
        Url::parse(&callback_url).map_err(|_| ServerError::InvalidCallbackUrl)?;

    // ----- Validate reset token
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{verification_token}");
    let valid = global_ctx
        .database
        .find_verification_by_identifier(&identifier)
        .await?
        .is_some_and(|verification| verification.expires_at > Utc::now());

    // ----- Build callback URL
    if valid {
        redirect_url
            .query_pairs_mut()
            .append_pair("token", &verification_token);
    } else {
        redirect_url
            .query_pairs_mut()
            .append_pair("error", "INVALID_TOKEN");
    }

    tracing::debug!(valid, "Password reset token validated");

    // ----- Redirect to callback
    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, redirect_url.as_str()))
        .finish())
}

// -------------------- Reset Password --------------------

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

#[derive(Debug, Serialize, ToSchema)]
pub struct ResetPasswordResponse {
    pub status: bool,
}

#[utoipa::path(
    post,
    path = "/reset-password",
    operation_id = "resetPassword",
    tag = "Authentication",
    description = "Resets a user's password using a valid password reset token.",
    request_body = ResetPasswordRequest,
    params(
        ("token" = Option<String>, Query, description = "Password reset token, if not supplied in the request body.")
    ),
    responses(
        (status = 200, description = "Password successfully reset.", body = ResetPasswordResponse)
    )
)]
#[tracing::instrument(name = "auth.reset_password", skip_all)]
/// Replaces the password associated with a valid, unexpired reset token.
pub async fn reset_password<D>(
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: Option<extract::Query<ResetPasswordQuery>>,
    body: extract::Json<ResetPasswordRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    let body = body.into_inner();
    let query = query.map(|query| query.into_inner());

    // ----- Check feature availability
    let password_reset_cfg = &config.authentication.password_reset;
    let email_and_password_cfg = &config.authentication.email_and_password;
    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Reset password").into());
    }

    // ----- Retrieve reset token
    let token = body
        .token
        .or_else(|| query.and_then(|query| query.token))
        .ok_or(ServerError::InvalidResetToken)?;

    // ----- Validate password
    if !plugin_ctx.is_password_valid(&body.new_password) {
        return Err(ServerError::InvalidPassword.into());
    }

    // ----- Validate reset token
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}");
    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .filter(|verification| verification.expires_at > Utc::now())
        .ok_or(ServerError::InvalidVerificationToken)?;

    // ----- Find user and credential account
    let user = store
        .find_user_by_id(&verification.value)
        .await?
        .ok_or(ServerError::UserNotFound)?;
    let mut credential = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .ok_or(ServerError::CredentialAccountNotFound)?;

    // ----- Hash new password
    let password_hash = global_ctx
        .hash_password(body.new_password)
        .await
        .map_err(|_| ServerError::PasswordHashingFailed)?;

    // ----- Consume reset token
    let consumed = store.consume_verification(&identifier).await?;
    if consumed.is_none_or(|verification| verification.expires_at <= Utc::now()) {
        return Err(ServerError::InvalidVerificationToken.into());
    }

    // ----- Update password
    credential.password_hash = Some(password_hash);
    store
        .update_account(credential)
        .await?
        .ok_or(ServerError::CredentialAccountNotFound)?;

    // ----- Revoke user sessions
    if password_reset_cfg.revoke_sessions {
        store.delete_user_sessions(&user.id.to_string()).await?;
    }
    tracing::info!(
        revoke_sessions = password_reset_cfg.revoke_sessions,
        "Password reset completed"
    );
    tracing::info!("Password updated successfully");

    // ----- Build response
    Ok(HttpResponse::Ok().json(ResetPasswordResponse { status: true }))
}
