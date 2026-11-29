use chrono::Utc;
use url::Url;
use uuid::Uuid;

use authr_common::types::{Account, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

// -------------------- Constants --------------------

const VERIFICATION_PREFIX_RESET_PASSWORD: &str = "reset-password:";

// -------------------- Verify Password --------------------

#[derive(Debug, Clone)]
pub struct VerifyPasswordInput {
    pub user_id: String,
    pub password: String,
}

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

    // ----- Check whether email and password authentication is enabled
    if !config.email_and_password.enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("email and password"));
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

#[derive(Debug, Clone)]
pub struct ChangePasswordInput {
    pub user_id: String,
    pub current_password: String,
    pub new_password: String,
    pub revoke_other_sessions: bool,
    pub current_session_id: String,
}

/// Changes an existing credential password.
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

    // ----- Check whether email and password authentication is enabled
    if !config.email_and_password.enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("email and password"));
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

#[derive(Debug, Clone)]
pub struct SetPasswordInput {
    pub user_id: String,
    pub new_password: String,
}

/// Sets a password for a user who does not currently have one.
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

    // ----- Check whether email and password authentication is enabled
    if !config.email_and_password.enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("email and password"));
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

#[derive(Debug, Clone)]
pub struct RequestPasswordResetInput {
    pub email: String,
    pub redirect_to: Option<String>,
    /// Absolute origin of the incoming HTTP request, e.g. `https://example.com`.
    pub request_origin: String,
}

/// Requests a password reset without revealing whether the email exists.
#[tracing::instrument(target = "operations::password::request_password_reset", skip_all, err)]
pub async fn request_password_reset<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: RequestPasswordResetInput,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Check whether password reset is enabled
    let email_config = &config.email_and_password;

    if !email_config.enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("email and password"));
    }

    let sender = email_config
        .reset_password_sender
        .as_ref()
        .ok_or(AuthrCoreError::PasswordResetDisabled)?;

    // ----- Validate email and callback URL
    let email = input.email.trim().to_lowercase();

    if !ctx.is_email_valid(&email) {
        return Err(AuthrCoreError::InvalidEmail);
    }

    if let Some(callback_url) = input.redirect_to.as_deref()
        && !config.base_url.is_allowed(callback_url)
    {
        return Err(AuthrCoreError::InvalidCallbackUrl);
    }

    // ----- Retrieve user
    let Some(user) = store.find_user_by_email(&email).await? else {
        // Avoid user enumeration

        let _ = generate_random_token();

        store
            .find_verification_by_identifier("dummy-reset-password-token")
            .await?;

        tracing::info!("Password reset requested");

        return Ok(());
    };

    // ----- Create reset verification
    let verification_token = generate_random_token();
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{verification_token}");

    store
        .create_verification(Verification::new(
            identifier,
            user.id.to_string(),
            Utc::now() + email_config.reset_password_token_expires_in,
        ))
        .await?;

    // ----- Build reset URL
    let origin =
        Url::parse(&input.request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    let mut reset_url = config
        .base_url
        .resolve(origin.host_str(), Some(origin.scheme()))
        .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    {
        let mut segments = reset_url
            .path_segments_mut()
            .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

        segments.pop_if_empty();

        segments.extend(
            config
                .base_path
                .split('/')
                .filter(|segment| !segment.is_empty()),
        );

        segments.push("reset-password");
        segments.push(&verification_token);
    }

    reset_url
        .query_pairs_mut()
        .append_pair("callbackURL", input.redirect_to.as_deref().unwrap_or(""));

    // ----- Deliver reset email
    sender
        .send_reset_password(user, reset_url.to_string(), verification_token)
        .await
        .map_err(AuthrCoreError::PasswordResetDeliveryFailed)?;

    tracing::info!("Password reset requested");

    Ok(())
}

// -------------------- Validate Password Reset Token --------------------

#[derive(Debug, Clone)]
pub struct ValidatePasswordResetTokenInput {
    pub token: String,
    pub callback_url: String,
}

#[derive(Debug, Clone)]
pub struct ValidatePasswordResetTokenResult {
    pub redirect_url: Url,
    pub valid: bool,
}

/// Validates a reset token and prepares the callback redirect URL.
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
    let config = ctx.config();

    // ----- Validate callback URL
    if !config.base_url.is_allowed(&input.callback_url) {
        return Err(AuthrCoreError::InvalidCallbackUrl);
    }

    let mut redirect_url =
        Url::parse(&input.callback_url).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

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

#[derive(Debug, Clone)]
pub struct ResetPasswordInput {
    pub token: String,
    pub new_password: String,
}

/// Replaces the password associated with a valid reset token.
#[tracing::instrument(target = "operations::password::reset_password", skip_all, err)]
pub async fn reset_password<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: ResetPasswordInput,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Check whether password reset is enabled
    let email_config = &config.email_and_password;

    if !email_config.enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("email and password"));
    }

    // ----- Validate new password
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
    if email_config.revoke_sessions_on_password_reset {
        store.delete_user_sessions(&user.id.to_string()).await?;
    }

    tracing::info!(
        revoke_sessions = email_config.revoke_sessions_on_password_reset,
        "Password reset completed"
    );

    Ok(())
}
