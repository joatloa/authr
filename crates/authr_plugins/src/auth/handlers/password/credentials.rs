use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract};
use utoipa::ToSchema;
use uuid::Uuid;

use authr_core::{AuthrDatabase, GlobalContext};

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, error::ServerError,
    middleware::get_authenticated_session, types::Account,
};

#[derive(Debug, Serialize, ToSchema)]
pub struct PasswordOperationResponse {
    pub status: bool,
}

// -------------------- Verify Password --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyPasswordRequest {
    /// Current password to verify.
    pub password: String,
}

#[utoipa::path(
    post,
    path = "/verify-password",
    operation_id = "verifyPassword",
    tag = "Authentication",
    description = "Verifies the authenticated user's current password.",
    request_body = VerifyPasswordRequest,
    responses(
        (status = 200, description = "Password successfully verified.", body = PasswordOperationResponse)
    )
)]
#[tracing::instrument(name = "auth.verify_password", skip_all)]
/// Verifies the authenticated user's current password.
pub async fn verify_password<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<VerifyPasswordRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let config = &plugin_ctx.config;

    // ----- Check feature availability
    let email_and_password_cfg = &config.authentication.email_and_password;
    if !email_and_password_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Verify password").into());
    }

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };
    let body = body.into_inner();

    // ----- Find credential account
    let account = global_ctx
        .database
        .find_account_by_provider("credential", &user_id)
        .await?
        .ok_or(ServerError::InvalidCredentials)?;
    let password_hash = account
        .password_hash
        .ok_or(ServerError::InvalidCredentials)?;

    // ----- Verify password
    if !global_ctx
        .verify_password(body.password, password_hash)
        .await
        .map_err(|_| ServerError::PasswordVerificationFailed)?
    {
        return Err(ServerError::InvalidPassword.into());
    }
    tracing::debug!("Password verified successfully");

    // ----- Build response
    Ok(HttpResponse::Ok().json(PasswordOperationResponse { status: true }))
}

// -------------------- Change Password --------------------

#[derive(Debug, Deserialize, ToSchema)]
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

#[utoipa::path(
    post,
    path = "/change-password",
    operation_id = "changePassword",
    tag = "Authentication",
    description = "Changes the authenticated user's password.",
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "Password successfully changed.", body = PasswordOperationResponse)
    )
)]
#[tracing::instrument(name = "auth.change_password", skip_all)]
/// Changes the authenticated user's existing password.
pub async fn change_password<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<ChangePasswordRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    // ----- Check feature availability
    let email_and_password_cfg = &config.authentication.email_and_password;
    if !email_and_password_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Change password").into());
    }

    // ----- Get authenticated user and session
    let (user_id, session_id) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.session.id.to_string(),
        )
    };
    let body = body.into_inner();

    // ----- Validate new password
    if !plugin_ctx.is_password_valid(&body.new_password) {
        return Err(ServerError::InvalidPassword.into());
    }

    // ----- Find credential account
    let mut account = store
        .find_account_by_provider("credential", &user_id)
        .await?
        .ok_or(ServerError::CredentialAccountNotFound)?;
    let password_hash = account
        .password_hash
        .as_deref()
        .ok_or(ServerError::CredentialAccountNotFound)?;

    // ----- Verify current password
    if !global_ctx
        .verify_password(body.current_password, password_hash.to_owned())
        .await
        .map_err(|_| ServerError::PasswordVerificationFailed)?
    {
        return Err(ServerError::InvalidPassword.into());
    }

    // ----- Update password
    account.password_hash = Some(
        global_ctx
            .hash_password(body.new_password)
            .await
            .map_err(|_| ServerError::PasswordHashingFailed)?,
    );
    store
        .update_account(account)
        .await?
        .ok_or(ServerError::CredentialAccountNotFound)?;

    // ----- Revoke other sessions
    if body.revoke_other_sessions {
        store.delete_other_sessions(&user_id, &session_id).await?;
    }
    tracing::info!(
        revoke_other_sessions = body.revoke_other_sessions,
        "Password changed successfully"
    );

    // ----- Build response
    Ok(HttpResponse::Ok().json(PasswordOperationResponse { status: true }))
}

// -------------------- Set Password --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPasswordRequest {
    /// New password to set.
    pub new_password: String,
}

#[utoipa::path(
    post,
    path = "/set-password",
    operation_id = "setPassword",
    tag = "Authentication",
    description = "Sets a password for an authenticated user who does not already have one.",
    request_body = SetPasswordRequest,
    responses(
        (status = 200, description = "Password successfully set.", body = PasswordOperationResponse)
    )
)]
#[tracing::instrument(name = "auth.set_password", skip_all)]
/// Sets a password for an authenticated user who doesn't already have one.
pub async fn set_password<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SetPasswordRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    // ----- Check feature availability
    let email_and_password_cfg = &config.authentication.email_and_password;
    if !email_and_password_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Verify password").into());
    }

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };
    let body = body.into_inner();

    // ----- Validate new password
    if !plugin_ctx.is_password_valid(&body.new_password) {
        return Err(ServerError::InvalidPassword.into());
    }

    // ----- Find existing credential account
    let account = store
        .find_account_by_provider("credential", &user_id)
        .await?;

    if account
        .as_ref()
        .is_some_and(|account| account.password_hash.is_some())
    {
        return Err(ServerError::PasswordAlreadySet.into());
    }

    // ----- Hash new password
    let password_hash = global_ctx
        .hash_password(body.new_password)
        .await
        .map_err(|_| ServerError::PasswordHashingFailed)?;

    // ----- Create or update credential account
    match account {
        Some(mut account) => {
            account.password_hash = Some(password_hash);
            store
                .update_account(account)
                .await?
                .ok_or(ServerError::CredentialAccountNotFound)?;
        }
        None => {
            let user_id = Uuid::parse_str(&user_id).map_err(|_| ServerError::InvalidCredentials)?;
            store
                .create_account(Account::new_credential(user_id, password_hash))
                .await?;
        }
    }

    tracing::info!("Password set successfully");

    // ----- Build response
    Ok(HttpResponse::Ok().json(PasswordOperationResponse { status: true }))
}
