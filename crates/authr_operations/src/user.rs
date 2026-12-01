use chrono::{Duration, Utc};

use authr_common::types::{User, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

use crate::utils::{build_delete_user_url, resolve_callback_url, resolve_request_origin};

// -------------------- Constants --------------------

pub const VERIFICATION_PREFIX_DELETE_USER: &str = "delete-user:";

// -------------------- Update User --------------------

/// Input for updating a user's profile.
#[derive(Debug, Clone)]
pub struct UpdateUserInput {
    /// ID of the user to update.
    pub user_id: String,
    /// New name. When `None`, the existing name is preserved.
    pub name: Option<String>,
    /// New image URL. `Some(None)` removes the existing image.
    /// `None` preserves the existing image.
    pub image: Option<Option<String>>,
}

/// Updates a user's profile information.
///
/// Validates the supplied fields, applies the changes, and persists the
/// updated user. Fields set to `None` remain unchanged.
///
/// # Example
///
/// ```ignore
/// let user = update_user(&ctx, UpdateUserInput {
///     user_id: user_id.to_string(),
///     name: Some("New name".to_owned()),
///     image: None,
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::user::update_user",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn update_user<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: UpdateUserInput,
) -> Result<User, AuthrCoreError> {
    let store = ctx.store();

    // ----- Validate update fields
    if input.name.is_none() && input.image.is_none() {
        return Err(AuthrCoreError::NoFieldsToUpdate);
    }

    if let Some(name) = input.name.as_deref()
        && !ctx.is_name_valid(name)
    {
        return Err(AuthrCoreError::InvalidName);
    }

    // ----- Retrieve current user
    let mut user = store
        .find_user_by_id(&input.user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // ----- Apply updates
    if let Some(name) = input.name {
        user.name = name;
    }

    if let Some(image) = input.image {
        user.image = image;
    }

    // ----- Persist updated user
    let user = store
        .update_user(user)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    tracing::info!(
        user_id = %user.id,
        "User updated"
    );

    Ok(user)
}

// -------------------- Delete User --------------------

/// Input for requesting deletion of the authenticated user's account.
#[derive(Clone)]
pub struct DeleteUserInput {
    /// ID of the user requesting account deletion.
    pub user_id: String,
    /// Current session's raw bearer token.
    pub session_token: String,
    /// Current password, required when the user has a credential account.
    pub password: Option<String>,
    /// Origin of the request, used to construct the verification URL.
    pub request_origin: String,
    /// Optional URL to redirect to after successful deletion.
    pub callback_url: Option<String>,
}

/// Outcome of an account deletion request.
#[derive(Debug, Clone)]
pub enum DeleteUserResult {
    /// The account was deleted immediately.
    Deleted,
    /// A verification email was sent to confirm account deletion.
    VerificationEmailSent,
}

/// Deletes a user's account after validating their session and identity.
///
/// Requires either a valid current password or a fresh session. If a deletion
/// email sender is configured, sends a single-use verification link and waits
/// for confirmation. Otherwise, deletes the account immediately. Failed
/// email delivery removes the pending verification.
///
/// # Example
///
/// ```ignore
/// let result = delete_user(&ctx, DeleteUserInput {
///     user_id: user_id.to_string(),
///     session_token: session_token.to_owned(),
///     password: Some("current-password".to_owned()),
///     request_origin: "https://app.example.com".to_owned(),
///     callback_url: None,
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::user::delete_user",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn delete_user<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: DeleteUserInput,
) -> Result<DeleteUserResult, AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let delete_user_cfg = &config.security.delete_user;

    // ----- Validation

    // Configuration
    if !delete_user_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("User deletion"));
    }

    // Urls
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let callback_url = resolve_callback_url(ctx, &request_origin, input.callback_url.as_deref())?;

    // Current session
    let session = store
        .find_session_by_token(&input.session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if session.expires_at <= Utc::now() || session.user_id.to_string() != input.user_id {
        return Err(AuthrCoreError::InvalidCredentials);
    }

    // ----- User
    let user = store
        .find_user_by_id(&input.user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // Verify password or require a fresh session
    if let Some(password) = input.password.as_deref() {
        let credential = store
            .find_account_by_provider("credential", &input.user_id)
            .await?;

        if password.chars().count() > config.authentication.email_and_password.max_password_length {
            return Err(AuthrCoreError::InvalidPassword);
        }

        let password_hash = credential
            .as_ref()
            .and_then(|account| account.password_hash.as_deref())
            .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

        if !ctx
            .verify_password(password.to_owned(), password_hash.to_owned())
            .await?
        {
            return Err(AuthrCoreError::InvalidPassword);
        }
    } else {
        let fresh_age = config.security.session.fresh_age;

        if fresh_age > Duration::zero() {
            let fresh_until = session.created_at + fresh_age;

            if Utc::now() >= fresh_until {
                return Err(AuthrCoreError::SessionNotFresh);
            }
        }
    }

    // ----- Send deletion verification when configured
    if let Some(sender) = delete_user_cfg.sender.as_ref() {
        let token = generate_random_token();
        let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{token}");
        let expires_at = Utc::now() + delete_user_cfg.token_expires_in;

        let verification = Verification::new(identifier.clone(), input.user_id.clone(), expires_at);

        // ----- Build callback URL
        let delete_user_url = build_delete_user_url(
            &request_origin,
            &config.base_path,
            &token,
            callback_url.as_deref(),
        )?;

        // ----- Persist verification
        store.create_verification(verification).await?;

        // ----- Send verification email
        if let Err(error) = sender
            .send_delete_account_verification(user.clone(), delete_user_url.to_string(), token)
            .await
        {
            tracing::error!(
                error = %error,
                user_id = %input.user_id,
                "Failed to send account deletion verification email"
            );

            store
                .delete_verifications_by_identifier(&identifier)
                .await?;

            return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
        }

        tracing::info!(
            user_id = %user.id,
            "Account deletion verification email sent"
        );

        return Ok(DeleteUserResult::VerificationEmailSent);
    }

    // ----- Delete user immediately when no sender is configured
    let deleted = store.delete_user_by_id(&input.user_id).await?;

    if !deleted {
        return Err(AuthrCoreError::UserNotFound);
    }

    Ok(DeleteUserResult::Deleted)
}

// -------------------- Delete User Callback --------------------

/// Input for confirming account deletion through a verification link.
#[derive(Clone)]
pub struct DeleteUserCallbackInput {
    /// ID of the user whose account is being deleted.
    pub user_id: String,
    /// Single-use deletion verification token.
    pub token: String,
    /// Origin of the request, used to construct the verification URL.
    pub request_origin: String,
    /// Optional URL to redirect to after successful deletion.
    pub callback_url: Option<String>,
}

/// Result for confirming account deletion through a verification link.
#[derive(Clone)]
pub struct DeleteUserCallbackResult {
    /// Optional URL to redirect to after successful deletion.
    pub callback_url: Option<String>,
}

/// Completes account deletion after the user follows the verification link.
///
/// Consumes the single-use token, validates its expiration and ownership,
/// then deletes the associated user account.
///
/// # Example
///
/// ```ignore
/// delete_user_callback(&ctx, DeleteUserCallbackInput {
///     user_id: user_id.to_string(),
///     token: verification_token,
///     request_origin: "https://app.example.com".to_owned(),
///     callback_url: None,
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::user::delete_user_callback",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn delete_user_callback<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: DeleteUserCallbackInput,
) -> Result<DeleteUserCallbackResult, AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let delete_user_cfg = &config.security.delete_user;

    // ----- Validation

    // Configuration
    if !delete_user_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("User deletion"));
    }

    // Urls
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let callback_url = resolve_callback_url(ctx, &request_origin, input.callback_url.as_deref())?;

    // ----- Verification
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", input.token);

    let verification = store
        .consume_verification(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    // validate expiration
    if verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::VerificationExpired);
    }

    // validate verification ownership
    let user_id = &verification.value;

    if user_id != &input.user_id {
        return Err(AuthrCoreError::InvalidVerificationToken);
    }

    // ----- Delete user
    let deleted = store.delete_user_by_id(&input.user_id).await?;

    if !deleted {
        return Err(AuthrCoreError::UserNotFound);
    }

    tracing::info!(
        user_id = %input.user_id,
        "Account deletion completed after verification"
    );

    Ok(DeleteUserCallbackResult { callback_url })
}
