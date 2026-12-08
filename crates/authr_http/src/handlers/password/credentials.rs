use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;

use authr_common::types::Account;
use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};
use uuid::Uuid;

use crate::{error::ServerError, middleware::session::get_authenticated_session};

// -------------------- Verify Password --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyPasswordRequest {
    /// Current password to verify.
    pub password: String,
}

#[tracing::instrument(name = "auth.verify_password", skip_all)]
/// Verifies the authenticated user's current password.
pub async fn verify_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<VerifyPasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };
    let body = body.into_inner();

    let config = ctx.config();
    let email_and_password_cfg = &config.authentication.email_and_password;
    if !email_and_password_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Verify password").into());
    }

    let account = ctx
        .store()
        .find_account_by_provider("credential", &user_id)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;
    let password_hash = account
        .password_hash
        .ok_or(AuthrCoreError::InvalidCredentials)?;
    if !ctx.verify_password(body.password, password_hash).await? {
        return Err(AuthrCoreError::InvalidPassword.into());
    }
    tracing::debug!("Password verified successfully");

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}

// -------------------- Change Password --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePasswordRequest {
    /// New password to set.
    pub new_password: String,

    /// Current password of the user.
    pub current_password: String,

    /// Whether to revoke all other sessions while preserving the current session.
    #[serde(default)]
    pub revoke_other_sessions: bool,
}

#[tracing::instrument(name = "auth.change_password", skip_all)]
/// Changes the authenticated user's existing password.
pub async fn change_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<ChangePasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let (user_id, session_id) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.session.id.to_string(),
        )
    };
    let body = body.into_inner();

    let store = ctx.store();
    let config = ctx.config();
    let email_and_password_cfg = &config.authentication.email_and_password;
    if !email_and_password_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Change password").into());
    }
    if !ctx.is_password_valid(&body.new_password) {
        return Err(AuthrCoreError::InvalidPassword.into());
    }

    let mut account = store
        .find_account_by_provider("credential", &user_id)
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;
    let password_hash = account
        .password_hash
        .as_deref()
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;
    if !ctx
        .verify_password(body.current_password, password_hash.to_owned())
        .await?
    {
        return Err(AuthrCoreError::InvalidPassword.into());
    }
    account.password_hash = Some(ctx.hash_password(body.new_password).await?);
    store
        .update_account(account)
        .await?
        .ok_or(AuthrCoreError::CredentialAccountNotFound)?;
    if body.revoke_other_sessions {
        store.delete_other_sessions(&user_id, &session_id).await?;
    }
    tracing::info!(
        revoke_other_sessions = body.revoke_other_sessions,
        "Password changed successfully"
    );

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}

// -------------------- Set Password --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPasswordRequest {
    /// New password to set.
    pub new_password: String,
}

#[tracing::instrument(name = "auth.set_password", skip_all)]
/// Sets a password for an authenticated user who doesn't already have one.
pub async fn set_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SetPasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };
    let body = body.into_inner();

    let store = ctx.store();
    let email_and_password_cfg = &ctx.config().authentication.email_and_password;
    if !email_and_password_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Set password").into());
    }
    if !ctx.is_password_valid(&body.new_password) {
        return Err(AuthrCoreError::InvalidPassword.into());
    }

    let account = store
        .find_account_by_provider("credential", &user_id)
        .await?;
    if account
        .as_ref()
        .is_some_and(|account| account.password_hash.is_some())
    {
        return Err(AuthrCoreError::PasswordAlreadySet.into());
    }
    let password_hash = ctx.hash_password(body.new_password).await?;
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
                Uuid::parse_str(&user_id).map_err(|_| AuthrCoreError::InvalidCredentials)?;
            store
                .create_account(Account::new_credential(user_id, password_hash))
                .await?;
        }
    }
    tracing::info!("Password set successfully");

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}
