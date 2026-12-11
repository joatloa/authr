use std::sync::Arc;

use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract, header};
use url::Url;

use authr_common::types::Verification;
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

use crate::{
    error::ServerError,
    middleware::origin::get_request_origin,
    utils::{helpers::build_password_reset_url, resolve_callback_url},
};

const VERIFICATION_PREFIX_RESET_PASSWORD: &str = "reset-password:";

// -------------------- Request Password Reset --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestPasswordReset {
    /// Email address of the user requesting a password reset.
    pub email: String,

    /// URL to redirect the user to after validating the reset token.
    pub redirect_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordPath {
    token: String,
}

#[tracing::instrument(name = "auth.request_password_reset", skip_all)]
/// Creates a reset token and passes the reset link to the configured sender.
pub async fn request_password_reset<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<RequestPasswordReset>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();
    let config = ctx.config();

    let body = body.into_inner();

    // ----- Check feature availability
    let email_and_password_cfg = &config.authentication.email_and_password;
    let password_reset_cfg = &config.authentication.password_reset;
    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Reset password").into());
    }

    let sender = password_reset_cfg
        .sender
        .as_ref()
        .ok_or(AuthrCoreError::PasswordResetSenderMissing)?;

    // ----- Validate email
    let email = body.email.trim().to_lowercase();
    if !ctx.is_email_valid(&email) {
        return Err(AuthrCoreError::InvalidEmail.into());
    }

    // ----- Resolve redirect URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let redirect_to = resolve_callback_url(&ctx, &request_origin, body.redirect_to.as_deref())?;

    // ----- Find user
    let Some(user) = store.find_user_by_email(&email).await? else {
        // ----- Perform dummy lookup
        let _ = generate_random_token();
        store
            .find_verification_by_identifier("dummy-reset-password-token")
            .await?;

        tracing::info!("Password reset requested");
        return Ok(HttpResponse::Ok().json(json!({
            "status": true,
            "message": "If this email exists in our system, check your email for the reset link"
        })));
    };

    // ----- Create reset token and URL
    let token = generate_random_token();
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}");

    let reset_url = build_password_reset_url(
        &request_origin,
        &config.base_path,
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

        return Err(AuthrCoreError::PasswordResetDeliveryFailed(error).into());
    }
    tracing::info!("Password reset requested");

    // ----- Build response
    Ok(HttpResponse::Ok().json(json!({
        "status": true,
        "message": "If this email exists in our system, check your email for the reset link"
    })))
}

// -------------------- Reset Password Callback --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallbackQuery {
    /// Unvalidated frontend URL to redirect to after token validation.
    #[serde(rename = "callbackURL")]
    pub callback_url: String,
}

#[tracing::instrument(name = "auth.reset_password_callback", skip_all)]
/// Validates a reset token and redirects to the supplied callback URL.
pub async fn reset_password_callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    path: extract::Path<ResetPasswordPath>,
    query: extract::Query<CallbackQuery>,
) -> Result<HttpResponse, ServerError> {
    // ----- Extract request parameters
    let verification_token = path.into_inner().token;
    let query = query.into_inner();

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, Some(&query.callback_url))?
        .ok_or(AuthrCoreError::InvalidCallbackUrl)?;

    let mut redirect_url =
        Url::parse(&callback_url).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    // ----- Validate reset token
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{verification_token}");
    let valid = ctx
        .store()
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetPasswordRequest {
    /// New password to set.
    pub new_password: String,

    /// Reset token, if supplied in the request body.
    pub token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetPasswordQuery {
    /// Reset token, if supplied as a query parameter.
    pub token: Option<String>,
}

#[tracing::instrument(name = "auth.reset_password", skip_all)]
/// Replaces the password associated with a valid, unexpired reset token.
pub async fn reset_password<D: AuthDatabase + 'static>(
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    query: Option<extract::Query<ResetPasswordQuery>>,
    body: extract::Json<ResetPasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();
    let config = ctx.config();

    let body = body.into_inner();
    let query = query.map(|query| query.into_inner());

    // ----- Check feature availability
    let password_reset_cfg = &config.authentication.password_reset;
    let email_and_password_cfg = &config.authentication.email_and_password;
    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Reset password").into());
    }

    // ----- Retrieve reset token
    let token = body
        .token
        .or_else(|| query.and_then(|query| query.token))
        .ok_or(ServerError::InvalidResetToken)?;

    // ----- Validate password
    if !ctx.is_password_valid(&body.new_password) {
        return Err(AuthrCoreError::InvalidPassword.into());
    }

    // ----- Validate reset token
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}");
    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .filter(|verification| verification.expires_at > Utc::now())
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    // ----- Find user and credential account
    let user = store
        .find_user_by_id(&verification.value)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;
    let mut credential = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

    // ----- Hash new password
    let password_hash = ctx.hash_password(body.new_password).await?;

    // ----- Consume reset token
    let consumed = store.consume_verification(&identifier).await?;
    if consumed.is_none_or(|verification| verification.expires_at <= Utc::now()) {
        return Err(AuthrCoreError::InvalidVerificationToken.into());
    }

    // ----- Update password
    credential.password_hash = Some(password_hash);
    store
        .update_account(credential)
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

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
    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}
