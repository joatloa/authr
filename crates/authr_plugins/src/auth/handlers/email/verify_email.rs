use std::fmt;

use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract, header};
use url::Url;
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrPool, crypto::generate_random_token, middleware::get_request_origin,
};

use super::{EMAIL_CHANGE_CONFIRMATION, EMAIL_CHANGE_VERIFICATION, EmailChangeVerification};
use crate::auth::{
    AuthPluginContext,
    cookies::{build_session_cookie, extract_session_token},
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    handlers::VERIFICATION_PREFIX_EMAIL,
    types::{Session, User, Verification},
    utils::{build_verify_email_url, request_metadata, resolve_callback_url, session_lifetime},
};

// -------------------- Constants --------------------

pub const VERIFY_EMAIL_PATH: &str = "/verify-email";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyEmailQuery {
    pub token: String,

    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum VerifyEmailError {
    FeatureDisabled,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    InvalidVerificationToken,
    VerificationExpired,
    UserNotFound,
    EmailVerificationSenderMissing,
    VerificationEmailDeliveryFailed,
    UserAlreadyExists,
    DatabaseError,
}

impl VerifyEmailError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin
            | Self::InvalidCallbackUrl
            | Self::InvalidVerificationToken
            | Self::VerificationExpired => StatusCode::BAD_REQUEST,
            Self::FeatureDisabled => StatusCode::FORBIDDEN,
            Self::UserNotFound => StatusCode::NOT_FOUND,
            Self::UserAlreadyExists => StatusCode::CONFLICT,
            Self::EmailVerificationSenderMissing | Self::DatabaseError => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::VerificationEmailDeliveryFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for VerifyEmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => "Email verification is disabled",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::InvalidVerificationToken => "Invalid verification token",
            Self::VerificationExpired => "Verification token has expired",
            Self::UserNotFound => "User not found",
            Self::EmailVerificationSenderMissing => "Email verification sender is not configured",
            Self::VerificationEmailDeliveryFailed => "Verification email delivery failed",
            Self::UserAlreadyExists => "User already exists",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for VerifyEmailError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = VERIFY_EMAIL_PATH,
    operation_id = "verifyEmail",
    tag = "Email",
    description = "Verify an email address using the supplied verification token.",
    params(
        ("token" = String, Query, description = "Email verification token."),
        ("callbackURL" = Option<String>, Query, description = "Optional URL to redirect to after verification.")
    ),
    responses(
        (status = 200, description = "Email verified successfully."),
        (status = 302, description = "Redirect to the callback URL after verification."),
        (status = 400, description = "Invalid request, callback URL, or verification token.", body = ErrorResponse),
        (status = 403, description = "Email verification is disabled.", body = ErrorResponse),
        (status = 404, description = "User not found.", body = ErrorResponse),
        (status = 409, description = "User already exists.", body = ErrorResponse),
        (status = 500, description = "Email verification configuration or database operation failed.", body = ErrorResponse),
        (status = 502, description = "Verification email delivery failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.verify_email", skip_all, err)]
pub async fn verify_email<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: extract::Query<VerifyEmailQuery>,
) -> Result<HttpResponse, VerifyEmailError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let plugin_cfg = &plugin_ctx.config;
    let query = query.into_inner();

    // ----- Request Metadata
    let (ip_address, user_agent) = request_metadata(&req);

    // ----- Validate Feature Configuration
    let email_verification_cfg = &plugin_cfg.authentication.email_verification;

    if !email_verification_cfg.enabled {
        return Err(VerifyEmailError::FeatureDisabled);
    }

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(VerifyEmailError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, query.callback_url.as_deref())
            .map_err(|_| VerifyEmailError::InvalidCallbackUrl)?;

    // ----- Consume and Validate Verification
    let result: Result<(User, bool), VerifyEmailError> = async {
        let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{}", query.token);

        let verification = store
            .consume_verification(&identifier)
            .await
            .map_err(|_| VerifyEmailError::DatabaseError)?
            .ok_or(VerifyEmailError::InvalidVerificationToken)?;

        if verification.expires_at <= Utc::now() {
            return Err(VerifyEmailError::VerificationExpired);
        }

        // ----- Handle Email Change Verification
        if let Ok(payload) =
            serde_json::from_str::<EmailChangeVerification>(&verification.value)
        {
            // ----- Validate Current Email
            let mut user = store
                .find_user_by_id(&payload.user_id)
                .await
                .map_err(|_| VerifyEmailError::DatabaseError)?
                .ok_or(VerifyEmailError::UserNotFound)?;

            if user.email.to_lowercase() != payload.current_email.to_lowercase() {
                return Err(VerifyEmailError::InvalidVerificationToken);
            }

            // ----- Confirm Email Change at Current Address
            if payload.request_type == EMAIL_CHANGE_CONFIRMATION {
                let sender = email_verification_cfg
                    .sender
                    .as_ref()
                    .ok_or(VerifyEmailError::EmailVerificationSenderMissing)?;

                let token = generate_random_token();
                let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

                let value = json!({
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
                    .await
                    .map_err(|_| VerifyEmailError::DatabaseError)?;

                let url = build_verify_email_url(
                    &request_origin,
                    &authr_cfg.base_path,
                    &token,
                    callback_url.as_deref(),
                )
                .map_err(|_| VerifyEmailError::InvalidCallbackUrl)?;

                // ----- Send Verification to New Address
                let mut recipient = user.clone();
                recipient.email = payload.new_email;

                if let Err(error) = sender.send_verification(recipient, url, token).await {
                    tracing::error!(
                        error = %error,
                        user_id = %user.id,
                        "Failed to send email verification to the new address"
                    );

                    store
                        .delete_verifications_by_identifier(&identifier)
                        .await
                        .map_err(|_| VerifyEmailError::DatabaseError)?;

                    return Err(VerifyEmailError::VerificationEmailDeliveryFailed);
                }

                tracing::info!(
                    user_id = %user.id,
                    "Email change confirmed at the current address; verification sent to the new address"
                );

                return Ok((user, true));
            }

            // ----- Validate Email Change Request Type
            if payload.request_type != EMAIL_CHANGE_VERIFICATION {
                return Err(VerifyEmailError::InvalidVerificationToken);
            }

            // ----- Validate New Email Availability
            if let Some(existing_user) = store
                .find_user_by_email(&payload.new_email)
                .await
                .map_err(|_| VerifyEmailError::DatabaseError)?
                && existing_user.id != user.id
            {
                return Err(VerifyEmailError::UserAlreadyExists);
            }

            // ----- Update User Email
            user.email = payload.new_email;

            let user = store
                .update_user(user)
                .await
                .map_err(|_| VerifyEmailError::DatabaseError)?
                .ok_or(VerifyEmailError::UserNotFound)?;

            tracing::info!(user_id = %user.id, "User email changed successfully");

            return Ok((user, true));
        }

        // ----- Verify Existing Email
        let mut user = store
            .find_user_by_id(&verification.value)
            .await
            .map_err(|_| VerifyEmailError::DatabaseError)?
            .ok_or(VerifyEmailError::UserNotFound)?;

        if user.email_verified {
            tracing::debug!(user_id = %user.id, "User email was already verified");
            return Ok((user, false));
        }

        user.email_verified = true;

        let user = store
            .update_user(user)
            .await
            .map_err(|_| VerifyEmailError::DatabaseError)?
            .ok_or(VerifyEmailError::UserNotFound)?;

        tracing::info!(user_id = %user.id, "User email verified successfully");

        Ok((user, false))
    }
    .await;

    // ----- Handle Verification Result
    let (user, is_email_change) = match result {
        Ok(result) => result,

        Err(VerifyEmailError::InvalidVerificationToken) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "INVALID_TOKEN",
                VerifyEmailError::InvalidVerificationToken,
            );
        }

        Err(VerifyEmailError::VerificationExpired) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "TOKEN_EXPIRED",
                VerifyEmailError::VerificationExpired,
            );
        }

        Err(VerifyEmailError::UserNotFound) => {
            return redirect_or_error(
                callback_url.as_deref(),
                "USER_NOT_FOUND",
                VerifyEmailError::UserNotFound,
            );
        }

        Err(error) => return Err(error),
    };

    // ----- Create Session if Enabled
    let session = if email_verification_cfg.auto_sign_in && !is_email_change {
        if let Some(token) = extract_session_token(&req) {
            if let Some(mut session) = store
                .find_session_by_token(&token)
                .await
                .map_err(|_| VerifyEmailError::DatabaseError)?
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
                            session_lifetime(plugin_cfg, true),
                        )
                        .await
                        .map_err(|_| VerifyEmailError::DatabaseError)?,
                )
            }
        } else {
            Some(
                store
                    .create_session(
                        Session::new(user.id, ip_address, user_agent),
                        session_lifetime(plugin_cfg, true),
                    )
                    .await
                    .map_err(|_| VerifyEmailError::DatabaseError)?,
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
            .status(StatusCode::FOUND)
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
    fallback: VerifyEmailError,
) -> Result<HttpResponse, VerifyEmailError> {
    // ----- Resolve Callback URL
    let Some(callback_url) = callback_url else {
        return Err(fallback);
    };

    let mut url = Url::parse(callback_url).map_err(|_| VerifyEmailError::InvalidCallbackUrl)?;

    // ----- Append Error Code
    url.query_pairs_mut().append_pair("error", error_code);

    // ----- Redirect to Callback
    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, url.to_string()))
        .finish())
}
