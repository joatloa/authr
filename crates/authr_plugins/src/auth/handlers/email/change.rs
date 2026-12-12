use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract};
use utoipa::ToSchema;
use uuid::Uuid;

use authr_core::{
    AuthrDatabase, GlobalContext, crypto::generate_random_token, middleware::get_request_origin,
};

use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    handlers::VERIFICATION_PREFIX_EMAIL,
    middleware::get_authenticated_session,
    types::{User, Verification},
    utils::{build_verify_email_url, resolve_callback_url},
};

pub const EMAIL_CHANGE_CONFIRMATION: &str = "change-email-confirmation";
pub const EMAIL_CHANGE_VERIFICATION: &str = "change-email-verification";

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

#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeEmailResponse {
    pub status: bool,
    pub message: Option<String>,
    pub user: Option<User>,
}

#[utoipa::path(
    post,
    path = "/change-email",
    operation_id = "changeEmail",
    tag = "Email",
    description = "Change the authenticated user's email address. Depending on configuration, the change may happen immediately or require email verification.",
    request_body = ChangeEmailRequest,
    responses(
        (status = 200, description = "Email change request processed successfully.", body = ChangeEmailResponse)
    )
)]
#[tracing::instrument(name = "auth.change_email", skip_all)]
pub async fn change_email<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<ChangeEmailRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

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
        return Err(ServerError::FeatureDisabled("Changing email").into());
    }

    // ----- Resolve Callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        body.callback_url.as_deref(),
    )?;

    // ----- Validate Current Session
    let session = store
        .find_session_by_token(&session_token)
        .await?
        .ok_or(ServerError::InvalidCredentials)?;

    if session.expires_at <= Utc::now() || session.user_id.to_string() != user_id {
        return Err(ServerError::InvalidCredentials.into());
    }

    // ----- Validate Session Freshness
    let fresh_age = config.security.session.fresh_age;
    if fresh_age > Duration::zero() && Utc::now() >= session.created_at + fresh_age {
        return Err(ServerError::SessionNotFresh.into());
    }

    // ----- Validate New Email
    let new_email = body.new_email.trim().to_lowercase();
    if !plugin_ctx.is_email_valid(&new_email) {
        return Err(ServerError::InvalidEmail.into());
    }

    // ----- Retrieve User
    let user = store
        .find_user_by_id(&user_id)
        .await?
        .ok_or(ServerError::UserNotFound)?;

    if user.email.to_lowercase() == new_email {
        return Err(ServerError::EmailUnchanged.into());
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
            ServerError::ChangeEmailSenderMissing
        } else {
            ServerError::EmailVerificationSenderMissing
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
            .ok_or(ServerError::UserNotFound)?;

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
                &global_ctx.config.base_path,
                &token,
                callback_url.as_deref(),
            )?;

            let sender = email_verification_cfg
                .sender
                .as_ref()
                .ok_or(ServerError::EmailVerificationSenderMissing)?;

            if let Err(error) = sender
                .send_verification(updated_user.clone(), url, token)
                .await
            {
                tracing::error!(error = %error, user_id = %updated_user.id, "Failed to send email verification after email change");
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await?;
                return Err(ServerError::VerificationEmailDeliveryFailed.into());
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

    store
        .create_verification(Verification::new(
            identifier.clone(),
            serde_json::to_string(&EmailChangeVerification {
                request_type: request_type.to_string(),
                user_id: user.id.to_string(),
                current_email: user.email.clone(),
                new_email: new_email.clone(),
            })
            .map_err(|_| ServerError::Internal)?,
            Utc::now() + email_verification_cfg.expires_in,
        ))
        .await?;

    // ----- Build Verification URL
    let url = build_verify_email_url(
        &request_origin,
        &global_ctx.config.base_path,
        &token,
        callback_url.as_deref(),
    )?;

    // ----- Send Email Change Verification
    let send_result = if user.email_verified {
        email_change_cfg
            .sender
            .as_ref()
            .ok_or(ServerError::ChangeEmailSenderMissing)?
            .send_change_email_confirmation(user.clone(), new_email.clone(), url, token)
            .await
    } else {
        email_verification_cfg
            .sender
            .as_ref()
            .ok_or(ServerError::EmailVerificationSenderMissing)?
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
        return Err(ServerError::VerificationEmailDeliveryFailed.into());
    }

    tracing::info!(user_id = %user.id, request_type, "Email change verification email sent");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(ChangeEmailResponse {
        status: true,
        message: Some("Verification email sent".to_string()),
        user: None,
    }))
}
