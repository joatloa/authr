use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use uuid::Uuid;

use crate::{
    core::{auth::AuthrContext, error::AuthrError, types::Account},
    database::store::AuthDatabase,
    http::{cookie::build_removal_session_cookie, middleware::session::AuthenticatedSession},
};

// -------------------- Update User - POST "/update-user" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// The new display name for the user.
    pub name: Option<String>,
    /// The new profile image URL. Pass `null` to remove it.
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    pub image: Option<Option<String>>,
}

fn deserialize_optional_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[tracing::instrument(name = "auth.update_user", skip_all)]
pub async fn update_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<UpdateUserRequest>,
) -> Result<HttpResponse, AuthrError> {
    let store = ctx.store();

    let body = body.into_inner();

    let extensions = req.extensions();
    let authenticated = extensions
        .get::<AuthenticatedSession>()
        .ok_or_else(|| AuthrError::InvalidCredentials)?;

    let user_id = authenticated.user.id;

    // ----- Validate update fields
    if body.name.is_none() && body.image.is_none() {
        tracing::warn!(user_id = %user_id, "User update contained no fields");

        return Ok(HttpResponse::BadRequest().json(json!({"message": "No fields to update"})));
    }

    if let Some(name) = body.name.as_deref()
        && !ctx.is_name_valid(name)
    {
        tracing::warn!(user_id = %user_id, "User update rejected: invalid name");
        return Err(AuthrError::InvalidName);
    }

    // ----- Apply user updates
    let mut user = authenticated.user.clone();

    if let Some(name) = body.name {
        user.name = name;
    }

    if let Some(image) = body.image {
        user.image = image;
    }

    // ----- Persist updated user
    let updated = store
        .update_user(user)
        .await?
        .ok_or(AuthrError::UserNotFound)?;

    tracing::info!(user_id = %updated.id, "User profile updated");

    Ok(HttpResponse::Ok().json(json!({
        "status": true,
        "user": updated
    })))
}

// -------------------- Change Password - POST "/change-password" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePasswordRequest {
    /// The new password to set
    pub new_password: String,
    /// The current password of the user
    pub current_password: String,
    #[serde(default)]
    /// revoke all sessions that are not the current one logged in by the user
    pub revoke_other_sessions: bool,
}

#[tracing::instrument(name = "auth.change_password", skip_all)]
pub async fn change_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<ChangePasswordRequest>,
) -> Result<HttpResponse, AuthrError> {
    let store = ctx.store();

    let body = body.into_inner();

    let extensions = req.extensions();
    let authenticated = extensions
        .get::<AuthenticatedSession>()
        .ok_or_else(|| AuthrError::InvalidCredentials)?;

    let user_id = authenticated.user.id.to_string();

    // ----- Validate new password
    if !ctx.is_password_vaild(&body.new_password) {
        tracing::warn!(user_id = %user_id, "Password change rejected by password length policy");
        return Err(AuthrError::InvalidPassword);
    }

    // ----- Retrieve credential account
    let mut account = store
        .find_account_by_provider("credential", &user_id)
        .await?
        .ok_or(AuthrError::InvalidCredentials)?;

    let password_hash = account
        .password_hash
        .as_deref()
        .ok_or(AuthrError::Internal)?;

    // ----- Verify current password
    if !ctx
        .verify_password(body.current_password, password_hash.to_string())
        .await?
    {
        tracing::warn!(user_id = %user_id, "Password change rejected: current password did not match");
        return Err(AuthrError::InvalidPassword);
    }

    // ----- Hash and update new password
    account.password_hash = Some(ctx.hash_password(body.new_password).await?);

    store
        .update_account(account)
        .await?
        .ok_or(AuthrError::InvalidCredentials)?;

    // ----- Revoke other sessions
    if body.revoke_other_sessions {
        store
            .delete_other_sessions(&user_id, &authenticated.session.id.to_string())
            .await?;
    }

    tracing::info!(
        user_id = %user_id,
        body.revoke_other_sessions,
        "Password changed"
    );

    Ok(HttpResponse::Ok().json(json!({
        "token": null,
        "user": authenticated.user
    })))
}

// -------------------- Set Password - POST "/set-password" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPasswordRequest {
    pub new_password: String,
}

#[tracing::instrument(name = "auth.set_password", skip_all)]
pub async fn set_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SetPasswordRequest>,
) -> Result<HttpResponse, AuthrError> {
    let store = ctx.store();

    let body = body.into_inner();

    let extensions = req.extensions();
    let authenticated = extensions
        .get::<AuthenticatedSession>()
        .ok_or_else(|| AuthrError::InvalidCredentials)?;

    let user_id = authenticated.user.id.to_string();

    // ----- Validate new password
    if !ctx.is_password_vaild(&body.new_password) {
        tracing::warn!(user_id = %user_id, "Password setting rejected by password policy");
        return Err(AuthrError::InvalidPassword);
    }

    // ----- Retrieve credential account
    let account = store
        .find_account_by_provider("credential", &user_id)
        .await?;

    // ----- Check whether a password is already set
    if account
        .as_ref()
        .is_some_and(|account| account.password_hash.is_some())
    {
        tracing::warn!(user_id = %user_id, "Password setting rejected: credential password already exists");

        return Ok(HttpResponse::BadRequest().json(json!({"message": "Password is already set"})));
    }

    // ----- Hash new password
    let password_hash = ctx.hash_password(body.new_password).await?;

    // ----- Create or update credential account
    match account {
        Some(mut account) => {
            account.password_hash = Some(password_hash);

            store
                .update_account(account)
                .await?
                .ok_or(AuthrError::InvalidCredentials)?;
        }
        None => {
            store
                .create_account(Account::new_credential(
                    Uuid::parse_str(&user_id).map_err(|_| AuthrError::Internal)?,
                    password_hash,
                ))
                .await?;
        }
    }

    tracing::info!(user_id = %user_id, "Credential password set");

    Ok(HttpResponse::Ok().json(json!({"status": true})))
}

// -------------------- Delete User - POST "/delete-user" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserRequest {
    /// Current password, required when the user has a credential password.
    pub password: Option<String>,
}

#[tracing::instrument(name = "auth.delete_user", skip_all)]
pub async fn delete_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<DeleteUserRequest>,
) -> Result<HttpResponse, AuthrError> {
    let store = ctx.store();

    let body = body.into_inner();

    let extensions = req.extensions();
    let authenticated = extensions
        .get::<AuthenticatedSession>()
        .ok_or_else(|| AuthrError::InvalidCredentials)?;

    let user_id = authenticated.user.id.to_string();

    // ----- Retrieve credential account
    let credential = store
        .find_account_by_provider("credential", &user_id)
        .await?;

    // ----- Verify current password when required
    if let Some(password_hash) = credential.and_then(|account| account.password_hash) {
        let Some(password) = body.password else {
            tracing::warn!(user_id = %user_id, "User deletion rejected: password required");

            return Ok(HttpResponse::BadRequest().json(json!({"message": "Password is required"})));
        };

        if password.len() > ctx.config().email_and_password.max_password_length
            || !ctx.verify_password(password, password_hash).await?
        {
            tracing::warn!(user_id = %user_id, "User deletion rejected: invalid password");
            return Err(AuthrError::InvalidPassword);
        }
    }

    // ----- Delete related records
    store.delete_user_sessions(&user_id).await?;
    store.delete_accounts_by_user_id(&user_id).await?;

    // ----- Delete user
    if !store.delete_user_by_id(&user_id).await? {
        return Err(AuthrError::UserNotFound);
    }

    tracing::info!(user_id = %user_id, "User account deleted");

    // ----- Clear session cookie
    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(json!({
            "success": true,
            "message": "User deleted"
        })))
}
