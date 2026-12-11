use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract};

use authr_common::types::Verification;
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

use crate::{
    cookies::build_removal_session_cookie,
    error::ServerError,
    middleware::{origin::get_request_origin, session::get_authenticated_session},
    utils::{helpers::build_delete_user_url, resolve_callback_url},
};

const VERIFICATION_PREFIX_DELETE_USER: &str = "delete-user:";

// -------------------- Update User --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// The new display name for the user.
    pub name: Option<String>,

    /// The new profile image URL. Pass `null` to remove it.
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    pub image: Option<Option<String>>,
}

/// Preserves the distinction between an omitted field and an explicit `null`.
fn deserialize_optional_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[tracing::instrument(name = "auth.update_user", skip_all)]
pub async fn update_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<UpdateUserRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };

    // ----- Validate update fields
    if body.name.is_none() && body.image.is_none() {
        return Err(AuthrCoreError::NoFieldsToUpdate.into());
    }
    if let Some(name) = body.name.as_deref()
        && !ctx.is_name_valid(name)
    {
        return Err(AuthrCoreError::InvalidName.into());
    }

    // ----- Load user
    let store = ctx.store();
    let mut user = store
        .find_user_by_id(&user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // ----- Update user
    if let Some(name) = body.name.clone() {
        user.name = name;
    }
    if let Some(image) = body.image.clone() {
        user.image = image;
    }

    let user = store
        .update_user(user)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    tracing::info!(user_id = %user.id, "User updated");

    // ----- Build response
    Ok(HttpResponse::Ok().json(json!({
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "emailVerified": user.email_verified,
            "image": user.image,
        },
    })))
}

// -------------------- Delete User --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserRequest {
    /// Current password, required when the user has a credential password.
    pub password: Option<String>,

    /// Optional URL to redirect to after successful deletion.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.delete_user", skip_all)]
pub async fn delete_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<DeleteUserRequest>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Check feature availability
    let delete_user_cfg = &config.security.delete_user;
    if !delete_user_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("User deletion").into());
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
    let callback_url = resolve_callback_url(&ctx, &request_origin, body.callback_url.as_deref())?;

    // ----- Validate session
    let session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;
    if session.expires_at <= Utc::now() || session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials.into());
    }

    // ----- Load user
    let user = store
        .find_user_by_id(&user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // ----- Verify password or session freshness
    if let Some(password) = body.password.as_deref() {
        let credential = store
            .find_account_by_provider("credential", &user_id)
            .await?;

        if password.chars().count() > config.authentication.email_and_password.max_password_length {
            return Err(AuthrCoreError::InvalidPassword.into());
        }

        let password_hash = credential
            .as_ref()
            .and_then(|account| account.password_hash.as_deref())
            .ok_or(AuthrCoreError::CredentialAccountNotFound)?;

        if !ctx
            .verify_password(password.to_owned(), password_hash.to_owned())
            .await?
        {
            return Err(AuthrCoreError::InvalidPassword.into());
        }
    } else {
        let fresh_age = config.security.session.fresh_age;
        if fresh_age > Duration::zero() && Utc::now() >= session.created_at + fresh_age {
            return Err(AuthrCoreError::SessionNotFresh.into());
        }
    }

    // ----- Send verification email or delete account
    let verification_email_sent = if let Some(sender) = delete_user_cfg.sender.as_ref() {
        // ----- Create verification token
        let token = generate_random_token();
        let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{token}");

        let expires_at = Utc::now() + delete_user_cfg.token_expires_in;

        let verification = Verification::new(identifier.clone(), user_id.clone(), expires_at);

        // Build delete url
        let delete_user_url = build_delete_user_url(
            &request_origin,
            &config.base_path,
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
            return Err(AuthrCoreError::VerificationEmailDeliveryFailed.into());
        }

        tracing::info!(user_id = %user.id, "Account deletion verification email sent");
        true
    } else {
        // ----- Delete account
        let deleted = store.delete_user_by_id(&user_id).await?;
        if !deleted {
            return Err(AuthrCoreError::UserNotFound.into());
        }
        false
    };

    // ----- Build response
    if verification_email_sent {
        Ok(HttpResponse::Ok().json(json!({
            "success": true,
            "message": "Verification email sent",
        })))
    } else {
        Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!({
                "success": true,
            })))
    }
}

// -------------------- Delete User Callback --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserCallbackRequest {
    pub token: String,

    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.delete_user_callback", skip_all)]
pub async fn delete_user_callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    query: extract::Query<DeleteUserCallbackRequest>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();

    // ----- Check feature availability
    let delete_user_cfg = &ctx.config().security.delete_user;
    if !delete_user_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("User deletion").into());
    }

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, query.callback_url.as_deref())?;

    // ----- Consume and validate verification
    let identifier = format!("{VERIFICATION_PREFIX_DELETE_USER}{}", query.token);
    let verification = store
        .consume_verification(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    if verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::VerificationExpired.into());
    }
    if verification.value != user_id {
        return Err(AuthrCoreError::InvalidVerificationToken.into());
    }

    // ----- Delete account
    if !store.delete_user_by_id(&user_id).await? {
        return Err(AuthrCoreError::UserNotFound.into());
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
        .json(json!({
            "success": true,
        })))
}
