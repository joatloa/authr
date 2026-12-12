use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract, header};
use url::Url;

use authr_core::{
    AuthrDatabase, GlobalContext, crypto::generate_random_token, middleware::get_request_origin,
};
use utoipa::ToSchema;

use crate::auth::{
    AuthPluginContext,
    cookies::{build_session_cookie, extract_session_token},
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    handlers::{EMAIL_CHANGE_CONFIRMATION, EMAIL_CHANGE_VERIFICATION, EmailChangeVerification},
    types::{Session, User, Verification},
    utils::{build_verify_email_url, request_metadata, resolve_callback_url, session_lifetime},
};

pub const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";

// -------------------- Send Verification Email --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendVerificationEmailRequest {
    pub email: String,
    /// Unvalidated URL to redirect to after successful verification.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SendVerificationEmailResponse {
    pub status: bool,
}

#[utoipa::path(
    post,
    path = "/send-verification-email",
    operation_id = "sendVerificationEmail",
    tag = "Email",
    description = "Send an email verification link to an unverified email address.",
    request_body = SendVerificationEmailRequest,
    responses(
        (status = 200, description = "Verification email request processed successfully.", body = SendVerificationEmailResponse)
    )
)]
#[tracing::instrument(name = "auth.send_verification_email", skip_all)]
pub async fn send_verification_email<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SendVerificationEmailRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    let body = body.into_inner();

    // ----- Validate Feature Configuration
    let email_verification_cfg = &config.authentication.email_verification;
    if !email_verification_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Email verification").into());
    }

    let sender = email_verification_cfg
        .sender
        .as_ref()
        .ok_or(ServerError::EmailVerificationSenderMissing)?;

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        body.callback_url.as_deref(),
    )?;

    // ----- Validate Email
    let email = body.email.trim().to_lowercase();
    if !plugin_ctx.is_email_valid(&email) {
        tracing::debug!("Send email verification: invalid email");

        return Err(ServerError::InvalidEmail.into());
    }

    // ----- Retrieve User
    let Some(user) = store.find_user_by_email(&email).await? else {
        tracing::debug!("Verification requested for an unknown email");

        return Ok(HttpResponse::Ok().json(SendVerificationEmailResponse { status: true }));
    };

    if user.email_verified {
        tracing::debug!("Verification requested for an already verified email");

        return Ok(HttpResponse::Ok().json(SendVerificationEmailResponse { status: true }));
    }

    // ----- Create Verification
    let token = generate_random_token();
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    let verification_url = build_verify_email_url(
        &request_origin,
        &global_ctx.config.base_path,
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

        return Err(ServerError::VerificationEmailDeliveryFailed.into());
    }

    tracing::info!("Verification email sent successfully");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(SendVerificationEmailResponse { status: true }))
}

// -------------------- Verify Email --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyEmailQuery {
    pub token: String,
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[utoipa::path(
    get,
    path = "/verify-email",
    operation_id = "verifyEmail",
    tag = "Email",
    description = "Verify an email address using the supplied verification token.",
    params(
        ("token" = String, Query, description = "Email verification token."),
        ("callbackURL" = Option<String>, Query, description = "Optional URL to redirect to after verification.")
    ),
    responses(
        (status = 200, description = "Email verified successfully."),
        (status = 302, description = "Redirect to the callback URL after verification.")
    )
)]
#[tracing::instrument(name = "auth.verify_email", skip_all)]
pub async fn verify_email<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: extract::Query<VerifyEmailQuery>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    let query = query.into_inner();

    // ----- Request metadata
    let (ip_address, user_agent) = request_metadata(&req);

    // ----- Validate Feature Configuration
    let email_verification_cfg = &config.authentication.email_verification;
    if !email_verification_cfg.enabled {
        return Err(ServerError::FeatureDisabled("Email verification").into());
    }

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        query.callback_url.as_deref(),
    )?;

    // ----- Consume and Validate Verification
    let result: Result<(User, bool), ServerError> = async {
        let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{}", query.token);
        let verification = store
            .consume_verification(&identifier)
            .await?
            .ok_or(ServerError::InvalidVerificationToken)?;

        if verification.expires_at <= Utc::now() {
            return Err(ServerError::VerificationExpired.into());
        }

        // ----- Handle Email Change Verification
        if let Ok(payload) =
            serde_json::from_str::<EmailChangeVerification>(&verification.value)
        {
            // ----- Validate Current Email
            let mut user = store
                .find_user_by_id(&payload.user_id)
                .await?
                .ok_or(ServerError::UserNotFound)?;

            if user.email.to_lowercase() != payload.current_email.to_lowercase() {
                return Err(ServerError::InvalidVerificationToken.into());
            }

            // ----- Confirm Email Change at Current Address
            if payload.request_type == EMAIL_CHANGE_CONFIRMATION {
                let sender = email_verification_cfg
                    .sender
                    .as_ref()
                    .ok_or(ServerError::EmailVerificationSenderMissing)?;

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
                    &global_ctx.config.base_path,
                    &token,
                    callback_url.as_deref(),
                )?;

                // ----- Send Verification to New Address
                let mut recipient = user.clone();
                recipient.email = payload.new_email;

                if let Err(error) = sender.send_verification(recipient, url, token).await {
                    tracing::error!(error = %error, user_id = %user.id, "Failed to send email verification to the new address");
                    store.delete_verifications_by_identifier(&identifier).await?;
                    return Err(ServerError::VerificationEmailDeliveryFailed.into());
                }

                tracing::info!(user_id = %user.id, "Email change confirmed at the current address; verification sent to the new address");
                return Ok((user, true));
            }

            // ----- Validate Email Change Request Type
            if payload.request_type != EMAIL_CHANGE_VERIFICATION {
                return Err(ServerError::InvalidVerificationToken.into());
            }

            // ----- Validate New Email Availability
            if let Some(existing_user) = store.find_user_by_email(&payload.new_email).await?
                && existing_user.id != user.id
            {
                return Err(ServerError::UserAlreadyExists.into());
            }

            // ----- Update User Email
            user.email = payload.new_email;

            let user = store
                .update_user(user)
                .await?
                .ok_or(ServerError::UserNotFound)?;

            tracing::info!(user_id = %user.id, "User email changed successfully");
            return Ok((user, true));
        }

        // ----- Verify Existing Email
        let mut user = store
            .find_user_by_id(&verification.value)
            .await?
            .ok_or(ServerError::UserNotFound)?;

        if user.email_verified {
            tracing::debug!(user_id = %user.id, "User email was already verified");
            return Ok((user, false));
        }

        user.email_verified = true;

        let user = store
            .update_user(user)
            .await?
            .ok_or(ServerError::UserNotFound)?;

        tracing::info!(user_id = %user.id, "User email verified successfully");
        Ok((user, false))
    }
    .await;

    // ----- Handle Verification Result
    let (user, is_email_change) = match result {
        Ok(result) => result,
        Err(ServerError::InvalidVerificationToken) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "INVALID_TOKEN",
                ServerError::InvalidVerificationToken,
            );
        }
        Err(ServerError::VerificationExpired) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "TOKEN_EXPIRED",
                ServerError::VerificationExpired,
            );
        }
        Err(ServerError::UserNotFound) => {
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
                            session_lifetime(plugin_ctx.config.security.session.expires_in, true),
                        )
                        .await?,
                )
            }
        } else {
            Some(
                store
                    .create_session(
                        Session::new(user.id, ip_address, user_agent),
                        session_lifetime(plugin_ctx.config.security.session.expires_in, true),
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
