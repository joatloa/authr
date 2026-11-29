use chrono::Utc;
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
}

#[derive(Debug, Clone)]
pub struct VerifyEmailResult {
    pub user: User,
    pub already_verified: bool,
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

    // ----- Find User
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

    // ----- Build Result
    Ok(VerifyEmailResult {
        user,
        already_verified: false,
    })
}
