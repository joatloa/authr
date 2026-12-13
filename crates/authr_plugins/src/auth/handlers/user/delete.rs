use argon2::Argon2;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract};
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrPool,
    crypto::{self, generate_random_token},
    middleware::get_request_origin,
};

use crate::auth::{
    AuthPluginContext,
    cookies::build_removal_session_cookie,
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    middleware::get_authenticated_session,
    types::Verification,
    utils::{build_delete_user_url, resolve_callback_url},
};

const VERIFICATION_PREFIX_DELETE_USER: &str = "delete-user:";

#[derive(Debug, Serialize, ToSchema)]
pub struct DeleteUserImmediateResponse {
    pub success: bool,
}

// -------------------- Delete User --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserRequest {
    /// Current password, required when the user has a credential password.
    pub password: Option<String>,

    /// Optional URL to redirect to after successful deletion.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeleteUserResponse {
    pub success: bool,
    pub message: String,
}

#[utoipa::path(
    post,
    path = "/delete-user",
    operation_id = "deleteUser",
    tag = "Authentication",
    description = "Deletes the authenticated user's account, optionally requiring email verification.",
    request_body = DeleteUserRequest,
    responses(
        (status = 200, description = "Verification email sent.", body = DeleteUserResponse),
        (status = 200, description = "Account deleted successfully.", body = DeleteUserImmediateResponse)
    )
)]
#[tracing::instrument(name = "auth.delete_user", skip_all)]
pub async fn delete_user<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    argon2: extract::Data<Argon2<'static>>,
    body: extract::Json<DeleteUserRequest>,
) -> Result<HttpResponse, ServerError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let config = &plugin_ctx.config;

    // ----- Check feature availability
    let delete_user_cfg = &config.security.delete_user;
    if !delete_user_cfg.enabled {
        return Err(ServerError::FeatureDisabled("User deletion").into());
    }

    // ----- Get authenticated user and session token
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())?;

    // ----- Validate session
    let session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(ServerError::InvalidCredentials)?;
    if session.expires_at <= Utc::now() || session.user_id.to_string() != user_id {
        return Err(ServerError::InvalidCredentials.into());
    }

    // ----- Load user
    let user = store
        .find_user_by_id(&user_id)
        .await?
        .ok_or(ServerError::UserNotFound)?;

    // ----- Verify password or session freshness
    if let Some(password) = body.password.as_deref() {
        let credential = store
            .find_account_by_provider("credential", &user_id)
            .await?;

        if password.chars().count() > config.authentication.email_and_password.max_password_length {
            return Err(ServerError::InvalidPassword.into());
        }

        let password_hash = credential
            .as_ref()
            .and_then(|account| account.password_hash.as_deref())
            .ok_or(ServerError::CredentialAccountNotFound)?;

        if !crypto::verify_password(
            argon2.into_inner(),
            password.to_owned(),
            password_hash.to_owned(),
        )
        .await
        .map_err(|_| ServerError::PasswordVerificationFailed)?
        {
            return Err(ServerError::InvalidPassword.into());
        }
    } else {
        let fresh_age = config.security.session.fresh_age;
        if fresh_age > Duration::zero() && Utc::now() >= session.created_at + fresh_age {
            return Err(ServerError::SessionNotFresh.into());
        }
    }

    // ----- Send verification email or delete account
    let verification_email_sent = if let Some(sender) = delete_user_cfg.sender.as_ref() {
        // ----- Create verification token
        let token = generate_random_token();
        let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{token}");

        let expires_at = Utc::now() + delete_user_cfg.token_expires_in;

        let verification = Verification::new(identifier.clone(), user_id.to_string(), expires_at);

        // Build delete url
        let delete_user_url = build_delete_user_url(
            &request_origin,
            &authr_cfg.base_path,
            &token,
            callback_url.as_deref(),
        )?;

        // ----- Store verification
        store.create_verification(verification).await?;

        // ----- Send verification email
        if let Err(error) = sender
            .send_delete_account_verification(user.clone(), delete_user_url.to_string(), token)
            .await
        {
            tracing::error!(error = %error, user_id = %user_id, "Failed to send account deletion verification email");
            store
                .delete_verifications_by_identifier(&identifier)
                .await?;
            return Err(ServerError::VerificationEmailDeliveryFailed.into());
        }

        tracing::info!(user_id = %user.id, "Account deletion verification email sent");
        true
    } else {
        // ----- Delete account
        let deleted = store.delete_user_by_id(&user_id).await?;
        if !deleted {
            return Err(ServerError::UserNotFound.into());
        }
        false
    };

    // ----- Build response
    if verification_email_sent {
        Ok(HttpResponse::Ok().json(DeleteUserResponse {
            success: true,
            message: "Verification email sent".to_owned(),
        }))
    } else {
        Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(DeleteUserImmediateResponse { success: true }))
    }
}

// -------------------- Delete User Callback --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserCallbackRequest {
    pub token: String,

    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[utoipa::path(
    get,
    path = "/delete-user/callback",
    operation_id = "deleteUserCallback",
    tag = "Authentication",
    description = "Validates the account deletion token and deletes the authenticated user's account.",
    params(
        ("token" = String, Query, description = "Account deletion verification token."),
        ("callbackURL" = Option<String>, Query, description = "Optional URL to redirect to after deletion.")
    ),
    responses(
        (status = 200, description = "Account deleted successfully.", body = DeleteUserImmediateResponse),
        (status = 302, description = "Redirect after successful account deletion.")
    )
)]
#[tracing::instrument(name = "auth.delete_user_callback", skip_all)]
pub async fn delete_user_callback<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: extract::Query<DeleteUserCallbackRequest>,
) -> Result<HttpResponse, ServerError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    // ----- Check feature availability
    let delete_user_cfg = &plugin_ctx.config.security.delete_user;
    if !delete_user_cfg.enabled {
        return Err(ServerError::FeatureDisabled("User deletion").into());
    }

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, query.callback_url.as_deref())?;

    // ----- Consume and validate verification
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", query.token);
    let verification = store
        .consume_verification(&identifier)
        .await?
        .ok_or(ServerError::InvalidVerificationToken)?;

    if verification.expires_at <= Utc::now() {
        return Err(ServerError::VerificationExpired.into());
    }
    if verification.value != user_id {
        return Err(ServerError::InvalidVerificationToken.into());
    }

    // ----- Delete account
    if !store.delete_user_by_id(&user_id).await? {
        return Err(ServerError::UserNotFound.into());
    }

    tracing::info!(user_id = %user_id, "Account deletion completed after verification");

    // ----- Redirect or return success
    if let Some(callback_url) = &callback_url {
        return Ok(HttpResponse::Found()
            .append_header((uniroute::header::LOCATION, callback_url.to_owned()))
            .cookie(build_removal_session_cookie())
            .finish());
    }

    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(DeleteUserImmediateResponse { success: true }))
}
