use chrono::{Duration, Utc};
use serde::Deserialize;
use uuid::Uuid;

use authr_common::types::{User, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

use crate::utils::build_verify_email_url;

// -------------------- Constants --------------------

/// Prefix used to identify email verification records in the store.
pub const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";

/// Request type for the first step of an email change.
///
/// Used when the user's existing email address is verified. A confirmation
/// email is sent to that address before verification is requested for the
/// new email address.
pub const EMAIL_CHANGE_CONFIRMATION: &str = "change-email-confirmation";

/// Request type used when the new email address must be verified.
pub const EMAIL_CHANGE_VERIFICATION: &str = "change-email-verification";

// -------------------- Send Verification Email --------------------

/// Input for sending an email verification message.
#[derive(Debug, Clone)]
pub struct SendVerificationEmailInput {
    /// Email address to send the verification message to.
    pub email: String,
    /// Optional URL to redirect to after successful verification.
    pub callback_url: Option<String>,
}

/// Sends an email verification message to an unverified user.
///
/// The email address is normalized before lookup. Unknown email addresses
/// and already verified users are ignored to avoid revealing account status.
///
/// A verification record is created before the email is sent. If delivery
/// fails, the verification record is removed.
///
/// # Example
///
/// ```ignore
/// use authr_operations::email::{SendVerificationEmailInput, send_verification_email};
///
/// let input = SendVerificationEmailInput {
///     email: "user@example.com".to_owned(),
///     callback_url: Some("https://app.example.com/verified".to_owned()),
/// };
///
/// send_verification_email(&ctx, input, "https://auth.example.com")
///     .await?;
/// # Ok::<(), authr_core::error::AuthrCoreError>(())
/// ```
///
/// The user receives a link similar to:
///
/// ```text
/// https://auth.example.com/api/auth/verify-email?token=<token>&callbackURL=https%3A%2F%2Fapp.example.com%2Fverified
/// ```
///
/// Following the link verifies the user's email address.
#[tracing::instrument(target = "operations::email::send_verification_email", skip_all, err)]
pub async fn send_verification_email<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    mut input: SendVerificationEmailInput,
    request_origin: &str,
) -> Result<(), AuthrCoreError> {
    let store = ctx.store();

    let config = ctx.config();
    let email_verification_cfg = &config.authentication.email_verification;

    // ----- Check Configuration
    if !email_verification_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Email verification"));
    }

    let Some(sender) = email_verification_cfg.sender.as_ref() else {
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
    let token = generate_random_token();

    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    // ----- Build Verification URL
    let verification_url = build_verify_email_url(
        request_origin,
        &config.base_url,
        &config.base_path,
        &token,
        input.callback_url.as_deref(),
    )?;

    // ----- Persist Verification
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

        return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
    }

    tracing::info!("Verification email sent successfully");

    Ok(())
}

// -------------------- Change Email --------------------

/// Input for requesting an email address change.
#[derive(Clone)]
pub struct ChangeEmailInput {
    /// ID of the user requesting the change.
    pub user_id: String,
    /// Raw token of the user's current session.
    pub session_token: String,
    /// New email address.
    pub new_email: String,
    /// Origin of the request, used to construct the verification URL.
    pub request_origin: String,
    /// Optional URL to redirect to after successful verification.
    pub callback_url: Option<String>,
}

/// Outcome of an email change request.
#[derive(Debug, Clone)]
pub enum ChangeEmailResult {
    /// The email address was updated immediately.
    ///
    /// This is possible for unverified users when
    /// `update_without_verification` is enabled.
    EmailUpdated(User),
    /// A verification or confirmation email was sent.
    VerificationEmailSent,
    /// The request was ignored because the new address is already registered.
    RequestIgnored,
}

#[derive(Debug, Deserialize)]
struct EmailChangeVerification {
    request_type: String,
    user_id: String,
    current_email: String,
    new_email: String,
    callback_url: Option<String>,
}

/// Requests a change to the user's email address.
///
/// The current session must be valid and sufficiently fresh. The email change
/// flow depends on whether the user's current email address is verified:
///
/// - **Verified user:** A confirmation email is sent to the current address.
///   After confirmation, a verification email is sent to the new address.
/// - **Unverified user:** A verification email is sent directly to the new
///   address, unless immediate updates are enabled.
/// - **Immediate update:** When `update_without_verification` is enabled,
///   an unverified user's email address is updated immediately. If an email
///   verification sender is configured, a verification message is also sent.
///
/// Existing email addresses are ignored to avoid revealing whether an address
/// is registered.
///
/// # Example: Changing an unverified user's email
///
/// ```ignore
/// use authr_operations::email::{ChangeEmailInput, change_email};
///
/// let input = ChangeEmailInput {
///     user_id: user.id.to_string(),
///     session_token: session_token.clone(),
///     new_email: "new@example.com".to_owned(),
///     request_origin: "https://auth.example.com".to_owned(),
///     callback_url: Some("https://app.example.com/account".to_owned()),
/// };
///
/// let result = change_email(&ctx, input).await?;
/// # Ok::<(), authr_core::error::AuthrCoreError>(())
/// ```
///
/// If immediate updates are disabled, the user receives a verification email
/// at `new@example.com`. Following the link updates the email address while
/// preserving the user's existing `email_verified` status.
///
/// # Example: Changing a verified user's email
///
/// ```ignore
/// use authr_operations::email::{ChangeEmailInput, change_email};
///
/// let input = ChangeEmailInput {
///     user_id: user.id.to_string(),
///     session_token: session_token.clone(),
///     new_email: "new@example.com".to_owned(),
///     request_origin: "https://auth.example.com".to_owned(),
///     callback_url: None,
/// };
///
/// let result = change_email(&ctx, input).await?;
/// # Ok::<(), authr_core::error::AuthrCoreError>(())
/// ```
///
/// The user first receives a confirmation email at their current address.
/// Following that link triggers a second verification email to the new address.
/// The email address is only changed after the new address is verified.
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
    let email_change_cfg = &config.authentication.email_change;
    let email_verification_cfg = &config.authentication.email_verification;

    // ----- Check Configuration
    if !email_change_cfg.enabled {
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

    let fresh_age = config.security.session.fresh_age;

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

        if can_send_verification {
            let token = generate_random_token();
            let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

            let verification = Verification::new(
                identifier.clone(),
                updated_user.id.to_string(),
                Utc::now() + email_verification_cfg.expires_in,
            );

            let url = build_verify_email_url(
                &input.request_origin,
                &config.base_url,
                &config.base_path,
                &token,
                input.callback_url.as_deref(),
            )?;

            store.create_verification(verification).await?;

            let sender = email_verification_cfg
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
        // Verify ownership of the new email before proceeding with the change.
        EMAIL_CHANGE_CONFIRMATION
    } else {
        // The current email is unverified, so verify ownership of the new email directly.
        EMAIL_CHANGE_VERIFICATION
    };

    // ----- Build Verification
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
        Utc::now() + email_verification_cfg.expires_in,
    );

    // ----- Build Verification URL
    let url = build_verify_email_url(
        &input.request_origin,
        &config.base_url,
        &config.base_path,
        &token,
        input.callback_url.as_deref(),
    )?;

    // ----- Persist Verification
    store.create_verification(verification).await?;

    // ----- Send Confirmation to Current Email or Verification to New Email
    let send_result = if user.email_verified {
        email_change_cfg
            .sender
            .as_ref()
            .expect("sender checked above")
            .send_change_email_confirmation(user.clone(), input.new_email.clone(), url, token)
            .await
    } else {
        email_verification_cfg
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

// -------------------- Verify Email --------------------

/// Input for verifying an email address using a verification token.
#[derive(Clone)]
pub struct VerifyEmailInput {
    /// Single-use verification token from the email link.
    pub token: String,
    /// Origin of the request, used to construct any subsequent verification URL.
    pub request_origin: String,
    /// Optional URL to redirect to after successful verification.
    pub callback_url: Option<String>,
}

/// Result of an email verification operation.
#[derive(Debug, Clone)]
pub struct VerifyEmailResult {
    /// The user whose email address was verified or changed.
    pub user: User,
    /// Whether the email address was already verified before this operation.
    pub already_verified: bool,
    /// Whether this operation was part of an email change flow.
    pub is_email_change: bool,
}

/// Consumes a verification token and verifies the associated email address.
///
/// This operation handles both ordinary email verification and email changes.
/// Verification tokens are single-use and are consumed before their contents
/// are processed.
///
/// For ordinary verification, the user's `email_verified` flag is set to true.
/// For email changes, the new address is updated after the required verification
/// steps, without automatically changing the user's existing verification status.
///
/// # Example: Verifying an email address
///
/// ```ignore
/// use authr_operations::email::{VerifyEmailInput, verify_email};
///
/// let input = VerifyEmailInput {
///     token: token_from_email_link,
///     request_origin: "https://auth.example.com".to_owned(),
///     callback_url: None,
/// };
///
/// let result = verify_email(&ctx, input).await?;
///
/// assert!(result.user.email_verified);
/// # Ok::<(), authr_core::error::AuthrCoreError>(())
/// ```
///
/// For a verified user's email change, the first confirmation link does not
/// update the email address. It sends a second verification email to the new
/// address. The second link completes the change.
#[tracing::instrument(target = "operations::email::verify_email", skip_all, err)]
pub async fn verify_email<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: VerifyEmailInput,
) -> Result<VerifyEmailResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();
    let email_verification_cfg = &config.authentication.email_verification;

    // ----- Check Configuration
    if !email_verification_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Email verification"));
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
    let config = ctx.config();
    let email_verification_cfg = &config.authentication.email_verification;

    // ----- Find and Validate User
    let mut user = store
        .find_user_by_id(&payload.user_id)
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // A verification link must not remain valid after the account's email address has changed.
    if user.email.to_lowercase() != payload.current_email.to_lowercase() {
        return Err(AuthrCoreError::InvalidVerificationToken);
    }

    // ----- Handle Current-Email Confirmation
    if payload.request_type == EMAIL_CHANGE_CONFIRMATION {
        let sender = email_verification_cfg
            .sender
            .as_ref()
            .ok_or(AuthrCoreError::EmailVerificationSenderMissing)?;

        // The confirmation link proves control of the current address.
        // The new address still needs to be verified separately.
        let token = generate_random_token();
        let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

        let next_payload = serde_json::json!({
            "request_type": EMAIL_CHANGE_VERIFICATION,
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
                Utc::now() + email_verification_cfg.expires_in,
            ))
            .await?;

        let callback_url = input
            .callback_url
            .as_deref()
            .or(payload.callback_url.as_deref());

        let verification_url = build_verify_email_url(
            &input.request_origin,
            &config.base_url,
            &config.base_path,
            &token,
            callback_url,
        )?;

        let mut recipient = user.clone();
        recipient.email = payload.new_email.clone();

        if let Err(error) = sender
            .send_verification(recipient, verification_url, token)
            .await
        {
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
    if payload.request_type != EMAIL_CHANGE_VERIFICATION {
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
