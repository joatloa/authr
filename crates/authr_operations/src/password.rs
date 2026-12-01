use chrono::Utc;
use url::Url;
use uuid::Uuid;

use authr_common::types::{Account, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

use crate::utils::{build_password_reset_url, resolve_callback_url, resolve_request_origin};

// -------------------- Constants --------------------

pub const VERIFICATION_PREFIX_RESET_PASSWORD: &str = "reset-password:";

// -------------------- Verify Password --------------------

/// Input for verifying a user's current password.
#[derive(Clone)]
pub struct VerifyPasswordInput {
    /// ID of the user whose password is being verified.
    pub user_id: String,
    /// Current password to verify.
    pub password: String,
}

/// Verifies a user's current credential password.
///
/// Returns an error if email and password authentication is disabled or the
/// supplied password is invalid.
///
/// # Example
///
/// ```ignore
/// verify_password(&ctx, VerifyPasswordInput {
///     user_id: user_id.to_string(),
///     password: current_password.to_owned(),
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::password::verify_password",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn verify_password<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: VerifyPasswordInput,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let email_and_password_cfg = &config.authentication.email_and_password;

    // ----- Check whether email and password authentication is enabled
    if !email_and_password_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Verify password"));
    }

    // ----- Retrieve credential account
    let account = store
        .find_account_by_provider("credential", &input.user_id)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    let password_hash = account
        .password_hash
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    // ----- Verify password
    if !ctx.verify_password(input.password, password_hash).await? {
        return Err(AuthrCoreError::InvalidPassword);
    }

    tracing::debug!("Password verified successfully");

    Ok(())
}

// -------------------- Change Password --------------------

/// Input for changing a user's existing password.
#[derive(Clone)]
pub struct ChangePasswordInput {
    /// ID of the user whose password is being changed.
    pub user_id: String,
    /// Current password used for verification.
    pub current_password: String,
    /// New password to set.
    pub new_password: String,
    /// Whether to revoke all other sessions after changing the password.
    pub revoke_other_sessions: bool,
    /// ID of the current session to preserve when revoking other sessions.
    pub current_session_id: String,
}

/// Changes an existing credential password.
///
/// Validates the new password and verifies the current password before
/// updating the credential account. Other sessions can optionally be revoked.
///
/// # Example
///
/// ```ignore
/// change_password(&ctx, ChangePasswordInput {
///     user_id: user_id.to_string(),
///     current_password: current_password.to_owned(),
///     new_password: new_password.to_owned(),
///     revoke_other_sessions: true,
///     current_session_id: session.id.to_string(),
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::password::change_password",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn change_password<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: ChangePasswordInput,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let email_and_password_cfg = &config.authentication.email_and_password;

    // ----- Check whether email and password authentication is enabled
    if !email_and_password_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Change password"));
    }

    // ----- Validate new password
    if !ctx.is_password_valid(&input.new_password) {
        return Err(AuthrCoreError::InvalidPassword);
    }

    // ----- Retrieve credential account
    let mut account = store
        .find_account_by_provider("credential", &input.user_id)
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

    let password_hash = account
        .password_hash
        .as_deref()
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

    // ----- Verify current password
    if !ctx
        .verify_password(input.current_password, password_hash.to_owned())
        .await?
    {
        return Err(AuthrCoreError::InvalidPassword);
    }

    // ----- Hash and persist new password
    account.password_hash = Some(ctx.hash_password(input.new_password).await?);

    store
        .update_account(account)
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

    // ----- Revoke other sessions if requested
    if input.revoke_other_sessions {
        store
            .delete_other_sessions(&input.user_id, &input.current_session_id)
            .await?;
    }

    tracing::info!(
        revoke_other_sessions = input.revoke_other_sessions,
        "Password changed successfully"
    );

    Ok(())
}

// -------------------- Set Password --------------------

/// Input for setting a password on a user without an existing password.
#[derive(Clone)]
pub struct SetPasswordInput {
    /// ID of the user whose password is being set.
    pub user_id: String,
    /// New password to set.
    pub new_password: String,
}

/// Sets a password for a user who does not currently have one.
///
/// Creates a credential account if one does not exist, or adds a password
/// to an existing credential account. Returns an error if a password is
/// already set.
///
/// # Example
///
/// ```ignore
/// set_password(&ctx, SetPasswordInput {
///     user_id: user_id.to_string(),
///     new_password: new_password.to_owned(),
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::password::set_password",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn set_password<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: SetPasswordInput,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let email_and_password_cfg = &config.authentication.email_and_password;

    // ----- Check whether email and password authentication is enabled
    if !email_and_password_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Set password"));
    }

    // ----- Validate new password
    if !ctx.is_password_valid(&input.new_password) {
        return Err(AuthrCoreError::InvalidPassword);
    }

    // ----- Retrieve existing credential account
    let account = store
        .find_account_by_provider("credential", &input.user_id)
        .await?;

    if account
        .as_ref()
        .is_some_and(|account| account.password_hash.is_some())
    {
        return Err(AuthrCoreError::PasswordAlreadySet);
    }

    // ----- Hash new password
    let password_hash = ctx.hash_password(input.new_password).await?;

    // ----- Update or create credential account
    match account {
        Some(mut account) => {
            account.password_hash = Some(password_hash);

            store
                .update_account(account)
                .await?
                .ok_or(AuthrCoreError::CredentialAccountNotFound)?;
        }
        None => {
            let user_id =
                Uuid::parse_str(&input.user_id).map_err(|_| AuthrCoreError::InvalidCredentials)?;

            store
                .create_account(Account::new_credential(user_id, password_hash))
                .await?;
        }
    }

    tracing::info!("Password set successfully");

    Ok(())
}

// -------------------- Request Password Reset --------------------

/// Input for requesting a password reset email.
#[derive(Debug, Clone)]
pub struct RequestPasswordResetInput {
    /// Email address associated with the account.
    pub email: String,
    /// Unvalidated URL to redirect the user to the frontend password reset page.
    pub redirect_to: Option<String>,
    /// Unvalidated origin of the incoming HTTP request.
    pub request_origin: String,
}

/// Requests a password reset without revealing whether the email exists.
///
/// Validates the email address and optional redirect URL, then sends a reset
/// email when the user exists. The email link points to Authr's password reset
/// callback endpoint, which validates the token before redirecting the user
/// to the frontend password reset page.
///
/// The reset token is single-use and expires after the configured duration.
/// Failed email delivery removes the pending verification.
///
/// # Example
///
/// ```ignore
/// request_password_reset(&ctx, RequestPasswordResetInput {
///     email: "user@example.com".to_owned(),
///     redirect_to: Some("https://app.example.com/reset-password".to_owned()),
///     request_origin: "https://auth.example.com".to_owned(),
/// }).await?;
/// ```
#[tracing::instrument(target = "operations::password::request_password_reset", skip_all, err)]
pub async fn request_password_reset<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: RequestPasswordResetInput,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let email_and_password_cfg = &config.authentication.email_and_password;
    let password_reset_cfg = &config.authentication.password_reset;

    // ----- Check whether password reset is enabled
    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Reset password"));
    }

    let sender = password_reset_cfg
        .sender
        .as_ref()
        .ok_or(AuthrCoreError::PasswordResetSenderMissing)?;

    // ----- Validation

    // Email
    let email = input.email.trim().to_lowercase();

    if !ctx.is_email_valid(&email) {
        return Err(AuthrCoreError::InvalidEmail);
    }

    // Urls
    let request_origin = resolve_request_origin(&ctx, &input.request_origin)?;
    let redirect_to = &resolve_callback_url(&ctx, &request_origin, input.redirect_to.as_deref())?;

    // ----- Retrieve user
    let Some(user) = store.find_user_by_email(&email).await? else {
        // TODO: This may not do anything actually

        let _ = generate_random_token();

        store
            .find_verification_by_identifier("dummy-reset-password-token")
            .await?;

        tracing::info!("Password reset requested");

        return Ok(());
    };

    // ----- Create reset verification
    let token = generate_random_token();
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}");

    // ----- Build reset URL
    let reset_url = build_password_reset_url(
        &request_origin,
        &config.base_path,
        &token,
        redirect_to.as_deref(),
    )?;

    // ----- Persist  verification
    store
        .create_verification(Verification::new(
            identifier.clone(),
            user.id.to_string(),
            Utc::now() + password_reset_cfg.expires_in,
        ))
        .await?;

    // ----- Deliver reset email
    if let Err(error) = sender
        .send_reset_password(user, reset_url.to_string(), token)
        .await
    {
        tracing::error!(error = %error, "Failed to send password reset email");

        store
            .delete_verifications_by_identifier(&identifier)
            .await?;

        return Err(AuthrCoreError::PasswordResetDeliveryFailed(error));
    }

    tracing::info!("Password reset requested");

    Ok(())
}

// -------------------- Validate Password Reset Token --------------------

/// Input for validating a password reset token.
#[derive(Clone)]
pub struct ValidatePasswordResetTokenInput {
    /// Password reset token received by the user.
    pub token: String,
    /// Unvalidated frontend URL to redirect the user to after token validation.
    pub callback_url: String,
    /// Unvalidated origin of the incoming HTTP request.
    pub request_origin: String,
}

/// Result of validating a password reset token.
#[derive(Debug, Clone)]
pub struct ValidatePasswordResetTokenResult {
    /// Frontend redirect URL containing the token or an error parameter.
    pub redirect_url: Url,
    /// Whether the reset token is valid and unexpired.
    pub valid: bool,
}

/// Validates a password reset token and prepares the frontend redirect URL.
///
/// Does not consume the token. Appends the token to the redirect URL when
/// valid, or an `INVALID_TOKEN` error parameter when the token is missing,
/// invalid, or expired. The token is consumed later by [`reset_password`].
///
/// # Example
///
/// ```ignore
/// let result = validate_password_reset_token(
///     &ctx,
///     ValidatePasswordResetTokenInput {
///         token: token.to_owned(),
///         callback_url: "https://app.example.com/reset-password".to_owned(),
///         request_origin: "https://auth.example.com".to_owned(),
///     },
/// ).await?;
///
/// if result.valid {
///     // Redirect the user to result.redirect_url.
/// }
/// ```
#[tracing::instrument(
    target = "operations::password::validate_password_reset_token",
    skip_all,
    err
)]
pub async fn validate_password_reset_token<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: ValidatePasswordResetTokenInput,
) -> Result<ValidatePasswordResetTokenResult, AuthrCoreError> {
    let store = ctx.store();

    // ----- Validate urls
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let callback_url = resolve_callback_url(ctx, &request_origin, Some(&input.callback_url))?
        .ok_or(AuthrCoreError::InvalidCallbackUrl)?;

    let mut redirect_url =
        Url::parse(&callback_url).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    // ----- Validate reset token
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{}", input.token);

    let valid = store
        .find_verification_by_identifier(&identifier)
        .await?
        .is_some_and(|verification| verification.expires_at > Utc::now());

    // ----- Prepare callback redirect
    if valid {
        redirect_url
            .query_pairs_mut()
            .append_pair("token", &input.token);
    } else {
        redirect_url
            .query_pairs_mut()
            .append_pair("error", "INVALID_TOKEN");
    }

    tracing::debug!(valid, "Password reset token validated");

    Ok(ValidatePasswordResetTokenResult {
        redirect_url,
        valid,
    })
}

// -------------------- Reset Password --------------------

/// Input for resetting a password using a valid reset token.
#[derive(Clone)]
pub struct ResetPasswordInput {
    /// Password reset token received by the user.
    pub token: String,
    /// New password to set.
    pub new_password: String,
}

/// Replaces the password associated with a valid reset token.
///
/// Validates the new password and reset token, then consumes the token and
/// updates the user's credential account. Existing sessions are revoked
/// when configured.
///
/// The token must be unexpired and must not have been used previously.
///
/// # Example
///
/// ```ignore
/// reset_password(&ctx, ResetPasswordInput {
///     token: token.to_owned(),
///     new_password: new_password.to_owned(),
/// }).await?;
/// ```
#[tracing::instrument(target = "operations::password::reset_password", skip_all, err)]
pub async fn reset_password<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: ResetPasswordInput,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let password_reset_cfg = &config.authentication.password_reset;
    let email_and_password_cfg = &config.authentication.email_and_password;

    // ----- Validation

    // Configuration
    if !email_and_password_cfg.enabled || !password_reset_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Reset password"));
    }

    // New password
    if !ctx.is_password_valid(&input.new_password) {
        return Err(AuthrCoreError::InvalidPassword);
    }

    // ----- Retrieve reset verification
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{}", input.token);

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .filter(|verification| verification.expires_at > Utc::now())
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    // ----- Retrieve user and credential account
    let user = store
        .find_user_by_id(&verification.value)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    let mut credential = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

    // ----- Hash new password
    // Hash before consuming the token so hashing failures leave it usable.
    let password_hash = ctx.hash_password(input.new_password).await?;

    // TODO: Do the following 2 steps atomically

    // ----- Consume reset verification
    // Consume atomically to prevent concurrent reuse.
    let consumed = store.consume_verification(&identifier).await?;

    if consumed.is_none_or(|verification| verification.expires_at <= Utc::now()) {
        return Err(AuthrCoreError::InvalidVerificationToken);
    }

    // ----- Persist new password
    credential.password_hash = Some(password_hash);

    store
        .update_account(credential)
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

    // ----- Revoke user sessions if configured
    if password_reset_cfg.revoke_sessions {
        store.delete_user_sessions(&user.id.to_string()).await?;
    }

    tracing::info!(
        revoke_sessions = password_reset_cfg.revoke_sessions,
        "Password reset completed"
    );

    Ok(())
}
