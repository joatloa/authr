use chrono::{Duration, Utc};

use authr_common::types::User;
use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};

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

#[derive(Debug, Clone)]
pub struct DeleteUserInput {
    pub user_id: String,
    pub session_token: String,
    pub password: Option<String>,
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
) -> Result<(), AuthrCoreError> {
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

    // ----- Retrieve credential account
    let credential = store
        .find_account_by_provider("credential", &input.user_id)
        .await?;

    // ----- Verify password or require a fresh session
    if let Some(password) = input.password.as_deref() {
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

    // ----- Delete related records
    store.delete_user_sessions(&input.user_id).await?;
    store.delete_accounts_by_user_id(&input.user_id).await?;

    // ----- Delete user
    if !store.delete_user_by_id(&input.user_id).await? {
        return Err(AuthrCoreError::UserNotFound);
    }

    tracing::info!(
        user_id = %user.id,
        "User account deleted"
    );

    Ok(())
}
