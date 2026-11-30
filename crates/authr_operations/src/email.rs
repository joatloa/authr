use chrono::{Duration, Utc};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use authr_common::types::{User, Verification};
use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};

// -------------------- Constants --------------------

pub const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";

// -------------------- Send Verification Email --------------------

#[derive(Debug, Clone)]
pub struct SendVerificationEmailInput {
    pub email: String,
    pub callback_url: Option<String>,
}

#[tracing::instrument(target = "operations::email::send_verification_email", skip_all, err)]
pub async fn send_verification_email<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    mut input: SendVerificationEmailInput,
    request_origin: &str,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Check Configuration
    let Some(sender) = config.email_verification.sender.as_ref() else {
        return Err(AuthrCoreError::EmailVerificationSenderMissing);
    };

    // ----- Normalize Email
    input.email = input.email.trim().to_lowercase();

    // ----- Find User
    let Some(user) = store.find_user_by_email(&input.email).await? else {
        // Do not reveal whether an email address belongs to an account.
        tracing::debug!("Verification requested for an unknown email");

        return Ok(());
    };

    // ----- Check Verification Status
    if user.email_verified {
        tracing::debug!("Verification requested for an already verified email");

        return Ok(());
    }

    // ----- Create Verification
    let token = Uuid::new_v4().to_string();

    store
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_EMAIL}{token}"),
            user.id.to_string(),
            Utc::now() + config.email_verification.expires_in,
        ))
        .await?;

    // ----- Build Verification URL
    let callback_url = input.callback_url.as_deref().unwrap_or("/");

    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &token)
        .append_pair("callbackURL", callback_url)
        .finish();

    let verification_url = format!(
        "{}/verify-email?{}",
        request_origin.trim_end_matches('/'),
        query
    );

    // ----- Send Verification Email
    sender
        .send_verification(user, verification_url, token)
        .await
        .map_err(|_| AuthrCoreError::VerificationEmailDeliveryFailed)?;

    tracing::info!("Verification email sent successfully");

    Ok(())
}

// -------------------- Verify Email --------------------

#[derive(Debug, Clone)]
pub struct VerifyEmailInput {
    pub token: String,
    pub request_origin: String,
    pub callback_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifyEmailResult {
    pub user: User,
    pub already_verified: bool,
    pub is_email_change: bool,
}

#[derive(Debug, Deserialize)]
struct EmailChangeVerification {
    request_type: String,
    user_id: String,
    current_email: String,
    new_email: String,
    callback_url: Option<String>,
}

#[tracing::instrument(target = "operations::email::verify_email", skip_all, err)]
pub async fn verify_email<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: VerifyEmailInput,
) -> Result<VerifyEmailResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Check Configuration
    if !config.email_verification.enabled {
        return Err(AuthrCoreError::EmailVerificationDisabled);
    }

    // ----- Consume Verification
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{}", input.token);

    let verification = store
        .consume_verification(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    // ----- Check Expiration
    if verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::VerificationExpired);
    }

    // ----- Handle Email Change Verification
    if let Ok(payload) = serde_json::from_str::<EmailChangeVerification>(&verification.value) {
        return verify_email_change(ctx, payload, &input).await;
    }

    // ----- Find User for Normal Email Verification
    let mut user = store
        .find_user_by_id(&verification.value)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // ----- Check Verification Status
    if user.email_verified {
        tracing::debug!(
            user_id = %user.id,
            "User email was already verified"
        );

        return Ok(VerifyEmailResult {
            user,
            already_verified: true,
            is_email_change: false,
        });
    }

    // ----- Update User
    user.email_verified = true;

    let user = store
        .update_user(user)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    tracing::info!(
        user_id = %user.id,
        "User email verified successfully"
    );

    Ok(VerifyEmailResult {
        user,
        already_verified: false,
        is_email_change: false,
    })
}

async fn verify_email_change<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    payload: EmailChangeVerification,
    input: &VerifyEmailInput,
) -> Result<VerifyEmailResult, AuthrCoreError> {
    let store = ctx.store();

    // ----- Find and Validate User
    let mut user = store
        .find_user_by_id(&payload.user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // A verification link must not remain valid after the account's
    // email address has changed.
    if user.email.to_lowercase() != payload.current_email.to_lowercase() {
        return Err(AuthrCoreError::InvalidVerificationToken);
    }

    // ----- Handle Current-Email Confirmation
    if payload.request_type == "change-email-confirmation" {
        let sender = ctx
            .config()
            .email_verification
            .sender
            .as_ref()
            .ok_or(AuthrCoreError::EmailVerificationSenderMissing)?;

        // The confirmation link proves control of the current address.
        // The new address still needs to be verified separately.
        let token = Uuid::new_v4().to_string();
        let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

        let next_payload = serde_json::json!({
            "request_type": "change-email-verification",
            "user_id": payload.user_id,
            "current_email": payload.current_email,
            "new_email": payload.new_email,
            "callback_url": payload.callback_url,
        })
        .to_string();

        store
            .create_verification(Verification::new(
                identifier.clone(),
                next_payload,
                Utc::now() + ctx.config().email_verification.expires_in,
            ))
            .await?;

        let callback_url = input
            .callback_url
            .as_deref()
            .or(payload.callback_url.as_deref());

        let url = build_email_verification_url(
            &input.request_origin,
            &ctx.config().base_path,
            &token,
            callback_url,
        )?;

        let mut recipient = user.clone();
        recipient.email = payload.new_email.clone();

        if let Err(error) = sender.send_verification(recipient, url, token).await {
            tracing::error!(
                error = %error,
                user_id = %user.id,
                "Failed to send email verification to the new address"
            );

            store
                .delete_verifications_by_identifier(&identifier)
                .await?;

            return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
        }

        tracing::info!(
            user_id = %user.id,
            "Email change confirmed at the current address; verification sent to the new address"
        );

        return Ok(VerifyEmailResult {
            user,
            already_verified: false,
            is_email_change: true,
        });
    }

    // ----- Handle New-Email Verification
    if payload.request_type != "change-email-verification" {
        return Err(AuthrCoreError::InvalidVerificationToken);
    }

    // ----- Ensure the New Email Is Still Available
    if let Some(existing_user) = store.find_user_by_email(&payload.new_email).await?
        && existing_user.id != user.id
    {
        return Err(AuthrCoreError::UserAlreadyExists);
    }

    // ----- Update Email Without Changing Verification Status
    user.email = payload.new_email;

    let user = store
        .update_user(user)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    tracing::info!(
        user_id = %user.id,
        "User email changed successfully"
    );

    Ok(VerifyEmailResult {
        user,
        already_verified: false,
        is_email_change: true,
    })
}

// -------------------- Change Email --------------------

const EMAIL_CHANGE_CONFIRMATION: &str = "change-email-confirmation";
const EMAIL_CHANGE_VERIFICATION: &str = "change-email-verification";

#[derive(Debug, Clone)]
pub struct ChangeEmailInput {
    pub user_id: String,
    pub session_token: String,
    pub new_email: String,
    pub request_origin: String,
    pub callback_url: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ChangeEmailResult {
    EmailUpdated(User),
    VerificationEmailSent,
    RequestIgnored,
}

#[tracing::instrument(
    target = "operations::user::change_email",
    skip_all,
    fields(user_id = %input.user_id),
    err
)]
pub async fn change_email<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    mut input: ChangeEmailInput,
) -> Result<ChangeEmailResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Check Configuration
    if !config.user.change_email_enabled {
        return Err(AuthrCoreError::FeatureDisabled("Changing email"));
    }

    // ----- Validate Current Session
    let session = store
        .find_session_by_token(&input.session_token)
        .await?
        .ok_or(AuthrCoreError::InvalidCredentials)?;

    if session.expires_at <= Utc::now() || session.user_id.to_string() != input.user_id {
        return Err(AuthrCoreError::InvalidCredentials);
    }

    let fresh_age = config.session.fresh_age;

    if fresh_age > Duration::zero() && Utc::now() >= session.created_at + fresh_age {
        return Err(AuthrCoreError::SessionNotFresh);
    }

    // ----- Normalize and Validate New Email
    input.new_email = input.new_email.trim().to_lowercase();

    if !ctx.is_email_valid(&input.new_email) {
        return Err(AuthrCoreError::InvalidEmail);
    }

    // ----- Retrieve Current User
    let user = store
        .find_user_by_id(&input.user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    if user.email.to_lowercase() == input.new_email {
        return Err(AuthrCoreError::EmailUnchanged);
    }

    // ----- Check Whether an Email Change Flow Is Available
    let can_update_without_verification =
        !user.email_verified && config.user.update_email_without_verification;

    let can_send_verification =
        config.email_verification.enabled && config.email_verification.sender.is_some();

    let can_send_confirmation =
        user.email_verified && config.user.change_email_sender.is_some() && can_send_verification;

    if !can_update_without_verification && !can_send_confirmation && !can_send_verification {
        return Err(if user.email_verified {
            AuthrCoreError::ChangeEmailSenderMissing
        } else {
            AuthrCoreError::EmailVerificationSenderMissing
        });
    }

    // ----- Avoid Revealing Whether the New Email Is Already Registered
    if store.find_user_by_email(&input.new_email).await?.is_some() {
        tracing::debug!(
            user_id = %user.id,
            "Email change requested for an existing email address"
        );

        return Ok(ChangeEmailResult::RequestIgnored);
    }

    // ----- Update Immediately When Allowed
    if can_update_without_verification {
        let mut updated_user = user.clone();
        updated_user.email = input.new_email.clone();

        let updated_user = store
            .update_user(updated_user)
            .await?
            .ok_or(AuthrCoreError::UserNotFound)?;

        // ----- Send Normal Email Verification When Configured
        if can_send_verification {
            let token = Uuid::new_v4().to_string();
            let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

            let verification = Verification::new(
                identifier.clone(),
                updated_user.id.to_string(),
                Utc::now() + config.email_verification.expires_in,
            );

            store.create_verification(verification).await?;

            let url = build_email_verification_url(
                &input.request_origin,
                &config.base_path,
                &token,
                input.callback_url.as_deref(),
            )?;

            let sender = config
                .email_verification
                .sender
                .as_ref()
                .expect("sender checked above");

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
                    .await?;

                return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
            }
        }

        tracing::info!(
            user_id = %updated_user.id,
            "User email updated"
        );

        return Ok(ChangeEmailResult::EmailUpdated(updated_user));
    }

    // ----- Prepare Email Change Verification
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
        "new_email": input.new_email,
        "callback_url": input.callback_url,
    })
    .to_string();

    let verification = Verification::new(
        identifier.clone(),
        verification_value,
        Utc::now() + config.email_verification.expires_in,
    );

    store.create_verification(verification).await?;

    // ----- Build Verification URL
    let url = build_email_verification_url(
        &input.request_origin,
        &config.base_path,
        &token,
        input.callback_url.as_deref(),
    )?;

    // ----- Send Confirmation to Current Email or Verification to New Email
    let send_result = if user.email_verified {
        config
            .user
            .change_email_sender
            .as_ref()
            .expect("sender checked above")
            .send_change_email_confirmation(user.clone(), input.new_email.clone(), url, token)
            .await
    } else {
        config
            .email_verification
            .sender
            .as_ref()
            .expect("sender checked above")
            .send_verification(
                User {
                    email: input.new_email.clone(),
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
            .await?;

        return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
    }

    tracing::info!(
        user_id = %user.id,
        request_type,
        "Email change verification email sent"
    );

    Ok(ChangeEmailResult::VerificationEmailSent)
}

fn build_email_verification_url(
    request_origin: &str,
    base_path: &str,
    token: &str,
    callback_url: Option<&str>,
) -> Result<String, AuthrCoreError> {
    let mut url = Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("verify-email");
    }

    let mut query = url.query_pairs_mut();
    query.append_pair("token", token);

    if let Some(callback_url) = callback_url {
        query.append_pair("callbackURL", callback_url);
    }

    drop(query);

    Ok(url.to_string())
}
