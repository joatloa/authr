use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract, header};
use url::Url;
use uuid::Uuid;

use authr_common::types::{Session, User, Verification};
use authr_core::crypto::generate_random_token;
use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};

use crate::middleware::origin::get_request_origin;
use crate::{
    cookies::{build_session_cookie, extract_session_token},
    error::ServerError,
    middleware::session::get_authenticated_session,
    utils::{helpers::build_verify_email_url, request_metadata, resolve_callback_url},
};

const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";
const EMAIL_CHANGE_CONFIRMATION: &str = "change-email-confirmation";
const EMAIL_CHANGE_VERIFICATION: &str = "change-email-verification";

#[derive(Debug, Deserialize)]
struct EmailChangeVerification {
    request_type: String,
    user_id: String,
    current_email: String,
    new_email: String,
}

// -------------------- Send Verification Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendVerificationEmailRequest {
    pub email: String,
    /// Unvalidated URL to redirect to after successful verification.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.send_verification_email", skip_all)]
pub async fn send_verification_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<SendVerificationEmailRequest>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();
    let config = ctx.config();

    let body = body.into_inner();

    // ----- Validate Feature Configuration
    let email_verification_cfg = &config.authentication.email_verification;
    if !email_verification_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Email verification").into());
    }

    let sender = email_verification_cfg
        .sender
        .as_ref()
        .ok_or(AuthrCoreError::EmailVerificationSenderMissing)?;

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, body.callback_url.as_deref())?;

    // ----- Validate Email
    let email = body.email.trim().to_lowercase();
    if !ctx.is_email_valid(&email) {
        tracing::debug!("Send email verification: invalid email");
        return Err(AuthrCoreError::InvalidEmail.into());
    }

    // ----- Retrieve User
    let Some(user) = store.find_user_by_email(&email).await? else {
        tracing::debug!("Verification requested for an unknown email");
        return Ok(HttpResponse::Ok().json(json!({ "status": true })));
    };

    if user.email_verified {
        tracing::debug!("Verification requested for an already verified email");
        return Ok(HttpResponse::Ok().json(json!({ "status": true })));
    }

    // ----- Create Verification
    let token = generate_random_token();
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    let verification_url = build_verify_email_url(
        &request_origin,
        &config.base_path,
        &token,
        callback_url.as_deref(),
    )?;

    store
        .create_verification(Verification::new(
            identifier.clone(),
            user.id.to_string(),
            Utc::now() + email_verification_cfg.expires_in,
        ))
        .await?;

    // ----- Send Verification Email
    if let Err(error) = sender
        .send_verification(user, verification_url, token)
        .await
    {
        tracing::error!(error = %error, "Failed to send verification email");
        store
            .delete_verifications_by_identifier(&identifier)
            .await?;
        return Err(AuthrCoreError::VerificationEmailDeliveryFailed.into());
    }

    tracing::info!("Verification email sent successfully");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}

// -------------------- Change Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeEmailRequest {
    pub new_email: String,
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.change_email", skip_all)]
pub async fn change_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<ChangeEmailRequest>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Feature Configuration
    let email_change_cfg = &config.authentication.email_change;
    let email_verification_cfg = &config.authentication.email_verification;
    if !email_change_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Changing email").into());
    }

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, body.callback_url.as_deref())?;

    // ----- Validate Current Session
    let session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if session.expires_at <= Utc::now() || session.user_id.to_string() != user_id {
        return Err(AuthrCoreError::InvalidCredentials.into());
    }

    // ----- Validate Session Freshness
    let fresh_age = config.security.session.fresh_age;
    if fresh_age > Duration::zero() && Utc::now() >= session.created_at + fresh_age {
        return Err(AuthrCoreError::SessionNotFresh.into());
    }

    // ----- Validate New Email
    let new_email = body.new_email.trim().to_lowercase();
    if !ctx.is_email_valid(&new_email) {
        return Err(AuthrCoreError::InvalidEmail.into());
    }

    // ----- Retrieve User
    let user = store
        .find_user_by_id(&user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    if user.email.to_lowercase() == new_email {
        return Err(AuthrCoreError::EmailUnchanged.into());
    }

    // ----- Determine Available Verification Flows
    let can_update_without_verification =
        !user.email_verified && email_change_cfg.update_without_verification;
    let can_send_verification =
        email_verification_cfg.enabled && email_verification_cfg.sender.is_some();
    let can_send_confirmation =
        user.email_verified && email_change_cfg.sender.is_some() && can_send_verification;

    let flow_available = if user.email_verified {
        can_send_confirmation
    } else {
        can_update_without_verification || can_send_verification
    };

    if !flow_available {
        return Err(if user.email_verified {
            AuthrCoreError::ChangeEmailSenderMissing
        } else {
            AuthrCoreError::EmailVerificationSenderMissing
        }
        .into());
    }

    // ----- Check Email Availability
    if store.find_user_by_email(&new_email).await?.is_some() {
        tracing::debug!(user_id = %user.id, "Email change requested for an existing email address");
        return Ok(HttpResponse::Ok().json(json!({ "status": true })));
    }

    // ----- Update Email Without Verification
    if can_update_without_verification {
        let mut updated_user = user.clone();
        updated_user.email = new_email.clone();

        let updated_user = store
            .update_user(updated_user)
            .await?
            .ok_or(AuthrCoreError::UserNotFound)?;

        // ----- Send Verification Email
        if can_send_verification {
            let token = generate_random_token();
            let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

            store
                .create_verification(Verification::new(
                    identifier.clone(),
                    updated_user.id.to_string(),
                    Utc::now() + email_verification_cfg.expires_in,
                ))
                .await?;

            let url = build_verify_email_url(
                &request_origin,
                &config.base_path,
                &token,
                callback_url.as_deref(),
            )?;

            let sender = email_verification_cfg
                .sender
                .as_ref()
                .ok_or(AuthrCoreError::EmailVerificationSenderMissing)?;

            if let Err(error) = sender
                .send_verification(updated_user.clone(), url, token)
                .await
            {
                tracing::error!(error = %error, user_id = %updated_user.id, "Failed to send email verification after email change");
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await?;
                return Err(AuthrCoreError::VerificationEmailDeliveryFailed.into());
            }
        }

        tracing::info!(user_id = %updated_user.id, "User email updated");

        // ----- Build Response
        return Ok(HttpResponse::Ok().json(json!({
            "status": true,
            "message": "Email updated",
            "user": updated_user,
        })));
    }

    // ----- Create Email Change Verification
    let request_type = if user.email_verified {
        EMAIL_CHANGE_CONFIRMATION
    } else {
        EMAIL_CHANGE_VERIFICATION
    };

    let token = Uuid::new_v4().to_string();
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    let verification_value = serde_json::json!({
        "request_type": request_type,
        "user_id": user.id.to_string(),
        "current_email": user.email,
        "new_email": new_email,
    })
    .to_string();

    store
        .create_verification(Verification::new(
            identifier.clone(),
            verification_value,
            Utc::now() + email_verification_cfg.expires_in,
        ))
        .await?;

    // ----- Build Verification URL
    let url = build_verify_email_url(
        &request_origin,
        &config.base_path,
        &token,
        callback_url.as_deref(),
    )?;

    // ----- Send Email Change Verification
    let send_result = if user.email_verified {
        email_change_cfg
            .sender
            .as_ref()
            .ok_or(AuthrCoreError::ChangeEmailSenderMissing)?
            .send_change_email_confirmation(user.clone(), new_email.clone(), url, token)
            .await
    } else {
        email_verification_cfg
            .sender
            .as_ref()
            .ok_or(AuthrCoreError::EmailVerificationSenderMissing)?
            .send_verification(
                User {
                    email: new_email,
                    ..user.clone()
                },
                url,
                token,
            )
            .await
    };

    if let Err(error) = send_result {
        tracing::error!(error = %error, user_id = %user.id, "Failed to send email change verification");
        store
            .delete_verifications_by_identifier(&identifier)
            .await?;
        return Err(AuthrCoreError::VerificationEmailDeliveryFailed.into());
    }

    tracing::info!(user_id = %user.id, request_type, "Email change verification email sent");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(json!({
        "status": true,
        "message": "Verification email sent",
    })))
}

// -------------------- Verify Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyEmailQuery {
    pub token: String,
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.verify_email", skip_all)]
pub async fn verify_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    query: extract::Query<VerifyEmailQuery>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();
    let config = ctx.config();

    let query = query.into_inner();

    // ----- Request metadata
    let (ip_address, user_agent) = request_metadata(&req);

    // ----- Validate Feature Configuration
    let email_verification_cfg = &config.authentication.email_verification;
    if !email_verification_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Email verification").into());
    }

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, query.callback_url.as_deref())?;

    // ----- Consume and Validate Verification
    let result: Result<(User, bool), AuthrCoreError> = async {
        let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{}", query.token);
        let verification = store
            .consume_verification(&identifier)
            .await?
            .ok_or(AuthrCoreError::InvalidVerificationToken)?;

        if verification.expires_at <= Utc::now() {
            return Err(AuthrCoreError::VerificationExpired);
        }

        // ----- Handle Email Change Verification
        if let Ok(payload) =
            serde_json::from_str::<EmailChangeVerification>(&verification.value)
        {
            // ----- Validate Current Email
            let mut user = store
                .find_user_by_id(&payload.user_id)
                .await?
                .ok_or(AuthrCoreError::UserNotFound)?;

            if user.email.to_lowercase() != payload.current_email.to_lowercase() {
                return Err(AuthrCoreError::InvalidVerificationToken);
            }

            // ----- Confirm Email Change at Current Address
            if payload.request_type == EMAIL_CHANGE_CONFIRMATION {
                let sender = email_verification_cfg
                    .sender
                    .as_ref()
                    .ok_or(AuthrCoreError::EmailVerificationSenderMissing)?;

                let token = generate_random_token();
                let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");
                let value = serde_json::json!({
                    "request_type": EMAIL_CHANGE_VERIFICATION,
                    "user_id": payload.user_id,
                    "current_email": payload.current_email,
                    "new_email": payload.new_email,
                })
                .to_string();

                store
                    .create_verification(Verification::new(
                        identifier.clone(),
                        value,
                        Utc::now() + email_verification_cfg.expires_in,
                    ))
                    .await?;

                let url = build_verify_email_url(
                    &request_origin,
                    &config.base_path,
                    &token,
                    callback_url.as_deref(),
                )?;

                // ----- Send Verification to New Address
                let mut recipient = user.clone();
                recipient.email = payload.new_email;

                if let Err(error) = sender.send_verification(recipient, url, token).await {
                    tracing::error!(error = %error, user_id = %user.id, "Failed to send email verification to the new address");
                    store.delete_verifications_by_identifier(&identifier).await?;
                    return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
                }

                tracing::info!(user_id = %user.id, "Email change confirmed at the current address; verification sent to the new address");
                return Ok((user, true));
            }

            // ----- Validate Email Change Request Type
            if payload.request_type != EMAIL_CHANGE_VERIFICATION {
                return Err(AuthrCoreError::InvalidVerificationToken);
            }

            // ----- Validate New Email Availability
            if let Some(existing_user) = store.find_user_by_email(&payload.new_email).await?
                && existing_user.id != user.id
            {
                return Err(AuthrCoreError::UserAlreadyExists);
            }

            // ----- Update User Email
            user.email = payload.new_email;

            let user = store
                .update_user(user)
                .await?
                .ok_or(AuthrCoreError::UserNotFound)?;

            tracing::info!(user_id = %user.id, "User email changed successfully");
            return Ok((user, true));
        }

        // ----- Verify Existing Email
        let mut user = store
            .find_user_by_id(&verification.value)
            .await?
            .ok_or(AuthrCoreError::UserNotFound)?;

        if user.email_verified {
            tracing::debug!(user_id = %user.id, "User email was already verified");
            return Ok((user, false));
        }

        user.email_verified = true;

        let user = store
            .update_user(user)
            .await?
            .ok_or(AuthrCoreError::UserNotFound)?;

        tracing::info!(user_id = %user.id, "User email verified successfully");
        Ok((user, false))
    }
    .await;

    // ----- Handle Verification Result
    let (user, is_email_change) = match result {
        Ok(result) => result,
        Err(AuthrCoreError::InvalidVerificationToken) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "INVALID_TOKEN",
                ServerError::InvalidVerificationToken,
            );
        }
        Err(AuthrCoreError::VerificationExpired) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "TOKEN_EXPIRED",
                ServerError::VerificationExpired,
            );
        }
        Err(AuthrCoreError::UserNotFound) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "USER_NOT_FOUND",
                ServerError::UserNotFound,
            );
        }
        Err(error) => return Err(error.into()),
    };

    // ----- Create Session if Enabled
    let session = if email_verification_cfg.auto_sign_in && !is_email_change {
        if let Some(token) = extract_session_token(&req) {
            if let Some(mut session) = store.find_session_by_token(&token).await?
                && session.user_id == user.id
                && session.expires_at > Utc::now()
            {
                session.token = token;
                Some(session)
            } else {
                Some(
                    store
                        .create_session(
                            Session::new(user.id, ip_address, user_agent),
                            ctx.session_lifetime(true),
                        )
                        .await?,
                )
            }
        } else {
            Some(
                store
                    .create_session(
                        Session::new(user.id, ip_address, user_agent),
                        ctx.session_lifetime(true),
                    )
                    .await?,
            )
        }
    } else {
        None
    };

    // ----- Build Response
    let mut response = HttpResponse::Ok();

    if let Some(session) = &session {
        response.cookie(build_session_cookie(session));
    }

    if let Some(callback_url) = callback_url {
        Ok(response
            .status(uniroute::StatusCode::FOUND)
            .append_header((header::LOCATION, callback_url))
            .finish())
    } else {
        Ok(response.json(json!({
            "status": true,
            "user": user
        })))
    }
}

// -------------------- Helpers --------------------

fn redirect_or_error(
    callback_url: Option<&str>,
    error_code: &str,
    fallback: ServerError,
) -> Result<HttpResponse, ServerError> {
    // ----- Resolve Callback URL
    let Some(callback_url) = callback_url else {
        return Err(fallback);
    };

    let mut url = Url::parse(callback_url).map_err(|_| ServerError::InvalidCallbackUrl)?;

    // ----- Append Error Code
    url.query_pairs_mut().append_pair("error", error_code);

    // ----- Redirect to Callback
    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, url.to_string()))
        .finish())
}
