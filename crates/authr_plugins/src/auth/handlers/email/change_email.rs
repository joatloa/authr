use std::fmt;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract, types::BoxBody};
use utoipa::ToSchema;
use uuid::Uuid;

use authr_core::{
    AuthrConfig, AuthrPool, crypto::generate_random_token, middleware::get_request_origin,
};

use super::{EMAIL_CHANGE_CONFIRMATION, EMAIL_CHANGE_VERIFICATION, VERIFICATION_PREFIX_EMAIL};
use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    types::{User, Verification},
    utils::get_authenticated_session,
    utils::{build_verify_email_url, resolve_callback_url},
};

// -------------------- Constants --------------------

pub const CHANGE_EMAIL_PATH: &str = "/change-email";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, Serialize)]
pub struct EmailChangeVerification {
    pub request_type: String,
    pub user_id: String,
    pub current_email: String,
    pub new_email: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeEmailRequest {
    pub new_email: String,

    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ChangeEmailResponse {
    pub status: bool,
    pub message: Option<String>,
    pub user: Option<User>,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum ChangeEmailError {
    Unauthenticated,
    FeatureDisabled,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    InvalidCredentials,
    SessionNotFresh,
    InvalidEmail,
    UserNotFound,
    EmailUnchanged,
    ChangeEmailSenderMissing,
    EmailVerificationSenderMissing,
    DatabaseError,
    VerificationSerializationFailed,
    VerificationEmailDeliveryFailed,
}

impl ChangeEmailError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated | Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::FeatureDisabled | Self::SessionNotFresh => StatusCode::FORBIDDEN,
            Self::InvalidRequestOrigin
            | Self::InvalidCallbackUrl
            | Self::InvalidEmail
            | Self::EmailUnchanged => StatusCode::BAD_REQUEST,
            Self::UserNotFound => StatusCode::NOT_FOUND,
            Self::ChangeEmailSenderMissing
            | Self::EmailVerificationSenderMissing
            | Self::DatabaseError
            | Self::VerificationSerializationFailed => StatusCode::INTERNAL_SERVER_ERROR,
            Self::VerificationEmailDeliveryFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for ChangeEmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::FeatureDisabled => "Changing email is disabled",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::InvalidCredentials => "Invalid session",
            Self::SessionNotFresh => "Session is not fresh enough",
            Self::InvalidEmail => "Invalid email address",
            Self::UserNotFound => "User not found",
            Self::EmailUnchanged => "New email matches the current email",
            Self::ChangeEmailSenderMissing => "Email change sender is not configured",
            Self::EmailVerificationSenderMissing => "Email verification sender is not configured",
            Self::DatabaseError => "Database operation failed",
            Self::VerificationSerializationFailed => {
                "Failed to serialize email change verification"
            }
            Self::VerificationEmailDeliveryFailed => "Verification email delivery failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for ChangeEmailError {
    type Body = BoxBody;

    fn to_response(self) -> HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code()).json(json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = CHANGE_EMAIL_PATH,
    operation_id = "changeEmail",
    tag = "Email",
    description = "Change the authenticated user's email address. Depending on configuration, the change may happen immediately or require email verification.",
    request_body = ChangeEmailRequest,
    responses(
        (status = 200, description = "Email change request processed successfully.", body = ChangeEmailResponse),
        (status = 400, description = "The request origin, callback URL, or new email address is invalid.", body = ErrorResponse),
        (status = 401, description = "Authentication or session validation failed.", body = ErrorResponse),
        (status = 403, description = "Email changing is disabled or the session is not fresh enough.", body = ErrorResponse),
        (status = 404, description = "The authenticated user was not found.", body = ErrorResponse),
        (status = 500, description = "Database, sender configuration, or verification serialization failed.", body = ErrorResponse),
        (status = 502, description = "Verification email delivery failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.change_email", skip_all, err)]
pub async fn change_email<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<ChangeEmailRequest>,
) -> Result<HttpResponse, ChangeEmailError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let body = body.into_inner();
    let plugin_cfg = &plugin_ctx.config;

    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();

        let authenticated =
            get_authenticated_session(&extensions).ok_or(ChangeEmailError::Unauthenticated)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Feature Configuration
    let email_change_cfg = &plugin_cfg.authentication.email_change;
    let email_verification_cfg = &plugin_cfg.authentication.email_verification;

    if !email_change_cfg.enabled {
        return Err(ChangeEmailError::FeatureDisabled);
    }

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(ChangeEmailError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| ChangeEmailError::InvalidCallbackUrl)?;

    // ----- Validate Current Session
    let session = store
        .find_session_by_token(&session_token)
        .await
        .map_err(|_| ChangeEmailError::DatabaseError)?
        .ok_or(ChangeEmailError::InvalidCredentials)?;

    if session.expires_at <= Utc::now() || session.user_id.to_string() != user_id {
        return Err(ChangeEmailError::InvalidCredentials);
    }

    // ----- Validate Session Freshness
    let fresh_age = plugin_cfg.security.session.fresh_age;

    if fresh_age > Duration::zero() && Utc::now() >= session.created_at + fresh_age {
        return Err(ChangeEmailError::SessionNotFresh);
    }

    // ----- Validate New Email
    let new_email = body.new_email.trim().to_lowercase();

    if !plugin_ctx.is_email_valid(&new_email) {
        return Err(ChangeEmailError::InvalidEmail);
    }

    // ----- Retrieve User
    let user = store
        .find_user_by_id(&user_id)
        .await
        .map_err(|_| ChangeEmailError::DatabaseError)?
        .ok_or(ChangeEmailError::UserNotFound)?;

    if user.email.to_lowercase() == new_email {
        return Err(ChangeEmailError::EmailUnchanged);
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
            ChangeEmailError::ChangeEmailSenderMissing
        } else {
            ChangeEmailError::EmailVerificationSenderMissing
        });
    }

    // ----- Check Email Availability
    if store
        .find_user_by_email(&new_email)
        .await
        .map_err(|_| ChangeEmailError::DatabaseError)?
        .is_some()
    {
        tracing::debug!(
            user_id = %user.id,
            "Email change requested for an existing email address"
        );

        return Ok(HttpResponse::Ok().json(json!({ "status": true })));
    }

    // ----- Update Email Without Verification
    if can_update_without_verification {
        let mut updated_user = user.clone();
        updated_user.email = new_email.clone();

        let updated_user = store
            .update_user(updated_user)
            .await
            .map_err(|_| ChangeEmailError::DatabaseError)?
            .ok_or(ChangeEmailError::UserNotFound)?;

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
                .await
                .map_err(|_| ChangeEmailError::DatabaseError)?;

            let url = build_verify_email_url(
                &request_origin,
                &authr_cfg.base_path,
                &token,
                callback_url.as_deref(),
            )
            .map_err(|_| ChangeEmailError::InvalidCallbackUrl)?;

            let sender = email_verification_cfg
                .sender
                .as_ref()
                .ok_or(ChangeEmailError::EmailVerificationSenderMissing)?;

            if let Err(error) = sender
                .send_verification(updated_user.clone(), url, token)
                .await
            {
                tracing::error!(
                    error = %error,
                    user_id = %updated_user.id,
                    "Failed to send email verification after email change"
                );

                store
                    .delete_verifications_by_identifier(&identifier)
                    .await
                    .map_err(|_| ChangeEmailError::DatabaseError)?;

                return Err(ChangeEmailError::VerificationEmailDeliveryFailed);
            }
        }

        tracing::info!(user_id = %updated_user.id, "User email updated");

        // ----- Build Response
        return Ok(HttpResponse::Ok().json(ChangeEmailResponse {
            status: true,
            message: Some("Email updated".to_string()),
            user: Some(updated_user),
        }));
    }

    // ----- Create Email Change Verification
    let request_type = if user.email_verified {
        EMAIL_CHANGE_CONFIRMATION
    } else {
        EMAIL_CHANGE_VERIFICATION
    };

    let token = Uuid::new_v4().to_string();
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    let verification_value = serde_json::to_string(&EmailChangeVerification {
        request_type: request_type.to_string(),
        user_id: user.id.to_string(),
        current_email: user.email.clone(),
        new_email: new_email.clone(),
    })
    .map_err(|_| ChangeEmailError::VerificationSerializationFailed)?;

    store
        .create_verification(Verification::new(
            identifier.clone(),
            verification_value,
            Utc::now() + email_verification_cfg.expires_in,
        ))
        .await
        .map_err(|_| ChangeEmailError::DatabaseError)?;

    // ----- Build Verification URL
    let url = build_verify_email_url(
        &request_origin,
        &authr_cfg.base_path,
        &token,
        callback_url.as_deref(),
    )
    .map_err(|_| ChangeEmailError::InvalidCallbackUrl)?;

    // ----- Send Email Change Verification
    let send_result = if user.email_verified {
        email_change_cfg
            .sender
            .as_ref()
            .ok_or(ChangeEmailError::ChangeEmailSenderMissing)?
            .send_change_email_confirmation(user.clone(), new_email.clone(), url, token)
            .await
    } else {
        email_verification_cfg
            .sender
            .as_ref()
            .ok_or(ChangeEmailError::EmailVerificationSenderMissing)?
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
        tracing::error!(
            error = %error,
            user_id = %user.id,
            "Failed to send email change verification"
        );

        store
            .delete_verifications_by_identifier(&identifier)
            .await
            .map_err(|_| ChangeEmailError::DatabaseError)?;

        return Err(ChangeEmailError::VerificationEmailDeliveryFailed);
    }

    tracing::info!(
        user_id = %user.id,
        request_type,
        "Email change verification email sent"
    );

    // ----- Build Response
    Ok(HttpResponse::Ok().json(ChangeEmailResponse {
        status: true,
        message: Some("Verification email sent".to_string()),
        user: None,
    }))
}
