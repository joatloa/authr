use chrono::{Duration, Utc};
use url::Url;

use authr_common::types::{User, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

// -------------------- Constants --------------------

const VERIFICATION_PREFIX_DELETE_USER: &str = "delete-user:";

// -------------------- Update User --------------------

#[derive(Debug, Clone)]
pub struct UpdateUserInput {
    pub user_id: String,
    pub name: Option<String>,
    pub image: Option<Option<String>>,
}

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

#[derive(Debug)]
pub struct DeleteUserInput {
    pub user_id: String,
    pub session_token: String,
    pub password: Option<String>,
    pub request_origin: String,
    pub callback_url: Option<String>,
}

#[derive(Debug, Clone)]
pub enum DeleteUserResult {
    Deleted,
    VerificationEmailSent,
}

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

    // ----- Check whether deletion is enabled
    if !config.user.delete_user_enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("User deletion"));
    }

    // ----- Validate current session authoritatively
    let session = store
        .find_session_by_token(&input.session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if session.expires_at <= Utc::now() || session.user_id.to_string() != input.user_id {
        return Err(AuthrCoreError::InvalidCredentials);
    }

    // ----- Retrieve user
    let user = store
        .find_user_by_id(&input.user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // ----- Verify password or require a fresh session
    if let Some(password) = input.password.as_deref() {
        let credential = store
            .find_account_by_provider("credential", &input.user_id)
            .await?;

        if password.chars().count() > config.email_and_password.max_password_length {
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
        let fresh_age = config.session.fresh_age;

        if fresh_age > Duration::zero() {
            let fresh_until = session.created_at + fresh_age;

            if Utc::now() >= fresh_until {
                return Err(AuthrCoreError::SessionNotFresh);
            }
        }
    }

    // ----- Send deletion verification when configured
    if let Some(sender) = config.user.delete_user_sender.as_ref() {
        let token = generate_random_token();
        let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{token}");
        let expires_at = Utc::now() + config.user.delete_token_expires_in;

        let value = serde_json::to_string(&(input.user_id.clone(), input.callback_url.clone()))
            .map_err(|_| {
                AuthrCoreError::InvalidConfiguration(
                    "failed to serialize account deletion verification",
                )
            })?;

        let verification = Verification::new(identifier.clone(), value, expires_at);

        // ----- Persist verification
        store.create_verification(verification).await?;

        // ----- Build callback URL
        let mut url =
            Url::parse(&input.request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

            segments.pop_if_empty();
            segments.extend(
                config
                    .base_path
                    .split('/')
                    .filter(|segment| !segment.is_empty()),
            );
            segments.push("delete-user");
            segments.push("callback");
        }

        url.query_pairs_mut().append_pair("token", &token);

        // ----- Send verification email
        if let Err(error) = sender
            .send_delete_account_verification(user.clone(), url.to_string(), token)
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
    store.delete_user_by_id(&input.user_id).await?;

    Ok(DeleteUserResult::Deleted)
}

// -------------------- Delete User Callback --------------------

#[derive(Debug)]
pub struct DeleteUserCallbackInput {
    pub user_id: String,
    pub token: String,
}

#[derive(Debug, Clone)]
pub struct DeleteUserCallbackResult {
    pub callback_url: Option<String>,
}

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

    // ----- Check whether deletion is enabled
    if !config.user.delete_user_enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("User deletion"));
    }

    // ----- Consume verification
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", input.token);

    let verification = store
        .consume_verification(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    // ----- Validate expiration
    if verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::VerificationExpired);
    }

    // ----- Validate verification ownership
    let (user_id, callback_url): (String, Option<String>) =
        serde_json::from_str(&verification.value)
            .map_err(|_| AuthrCoreError::InvalidVerificationToken)?;

    if user_id != input.user_id {
        return Err(AuthrCoreError::InvalidVerificationToken);
    }

    // ----- Delete user
    store.delete_user_by_id(&user_id).await?;

    tracing::info!(
        user_id = %input.user_id,
        "Account deletion completed after verification"
    );

    Ok(DeleteUserCallbackResult { callback_url })
}
