use chrono::Utc;

use authr_common::types::{Session, User, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

use crate::{auth::MetadataConfig, email::VERIFICATION_PREFIX_EMAIL};

// -------------------- Sign Up --------------------

#[derive(Debug, Clone)]
pub struct SignUpInput {
    /// Email address of the user.
    pub email: String,
    /// Password of the user.
    pub password: String,
    /// Name of the user.
    pub name: String,
    /// Profile image URL of the user.
    pub image: Option<String>,
    /// Whether the session should be remembered.
    pub remember_me: bool,
    /// URL to use for the email verification callback.
    pub callback_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SignUpResult {
    pub token: Option<String>,
    pub user: User,
    pub session: Option<Session>,
}

#[tracing::instrument(
    target = "operations::auth::email::sign_up",
    skip_all,
    fields(
        remember_me = input.remember_me,
        auto_sign_in = ctx.config().email_and_password.auto_sign_in
    ),
    err
)]
pub async fn sign_up<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    mut input: SignUpInput,
    metadata: MetadataConfig,
    request_origin: &str,
) -> Result<SignUpResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    let email_config = &config.email_and_password;
    let verification_config = &config.email_verification;

    // ----- Check Configuration
    if !email_config.enabled || email_config.disable_sign_up {
        return Err(AuthrCoreError::AuthenticationDisabled("Sign Up"));
    }

    // ----- Normalize and Validate Input
    input.email = input.email.trim().to_lowercase();
    input.name = input.name.trim().to_owned();

    if !ctx.is_email_valid(&input.email) {
        tracing::debug!("Registration rejected: invalid email");
        return Err(AuthrCoreError::InvalidEmail);
    }

    if !ctx.is_password_valid(&input.password) {
        tracing::debug!("Registration rejected: invalid password");
        return Err(AuthrCoreError::InvalidPassword);
    }

    if !ctx.is_name_valid(&input.name) {
        tracing::debug!("Registration rejected: invalid name");
        return Err(AuthrCoreError::InvalidName);
    }

    // ----- Determine Duplicate Response Behavior
    let require_email_verification =
        verification_config.enabled && email_config.require_email_verification;

    let should_return_generic_duplicate_response =
        require_email_verification || !email_config.auto_sign_in;

    // ----- Check Whether User Already Exists
    if store.find_user_by_email(&input.email).await?.is_some() {
        tracing::debug!("Registration attempted with an existing email");

        if !should_return_generic_duplicate_response {
            return Err(AuthrCoreError::UserAlreadyExists);
        }

        // Hash the password to reduce timing differences between
        // existing and non-existing email registration attempts.
        ctx.hash_password(input.password.clone()).await?;

        // Build a synthetic user matching the normal registration response.
        let synthetic_user = User::new(input.name, input.email, false, input.image);

        return Ok(SignUpResult {
            token: None,
            user: synthetic_user,
            session: None,
        });
    }

    // ----- Create User with a Credential Account
    let password_hash = ctx.hash_password(input.password).await?;

    let user = store
        .create_user_with_credential(
            User::new(input.name, input.email, false, input.image),
            password_hash,
        )
        .await?;

    tracing::info!(
        user_id = %user.id,
        "User registered successfully"
    );

    // ----- Send Email Verification
    if require_email_verification {
        if verification_config.send_on_sign_up {
            let Some(sender) = verification_config.sender.as_ref() else {
                return Err(AuthrCoreError::EmailVerificationSenderMissing);
            };

            let token = generate_random_token();

            store
                .create_verification(Verification::new(
                    format!("{VERIFICATION_PREFIX_EMAIL}{token}"),
                    user.id.to_string(),
                    Utc::now() + verification_config.expires_in,
                ))
                .await?;

            let callback_url = input.callback_url.as_deref().unwrap_or("/");

            let verification_url = format!(
                "{}{}/verify-email?token={}&callbackURL={}",
                request_origin, config.base_path, token, callback_url,
            );

            sender
                .send_verification(user.clone(), verification_url, token)
                .await
                .map_err(|_| AuthrCoreError::VerificationEmailDeliveryFailed)?;
        }

        tracing::info!(
            user_id = %user.id,
            "Registration completed; email verification required"
        );

        return Ok(SignUpResult {
            token: None,
            user,
            session: None,
        });
    }

    // ----- Skip Auto Sign-In When Disabled
    if !email_config.auto_sign_in {
        tracing::info!(
            user_id = %user.id,
            "Registration completed without automatic sign-in"
        );

        return Ok(SignUpResult {
            token: None,
            user,
            session: None,
        });
    }

    // ----- Create Session
    let lifetime = ctx.session_lifetime(input.remember_me);

    let session = store
        .create_session(
            Session::new(user.id, metadata.ip_address, metadata.user_agent),
            lifetime,
        )
        .await?;

    let token = Some(session.token.clone());

    tracing::info!(
        user_id = %user.id,
        session_id = %session.id,
        "Registration completed"
    );

    // ----- Build Result
    Ok(SignUpResult {
        token,
        user,
        session: Some(session),
    })
}

// -------------------- Sign In --------------------

#[derive(Debug, Clone)]
pub struct SignInEmailInput {
    pub email: String,
    pub password: String,
    pub remember_me: bool,
    pub callback_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SignInResult {
    pub token: String,
    pub user: User,
    pub session: Session,
    pub callback_url: Option<String>,
}

#[tracing::instrument(
    target = "operations::auth::email::sign_in_email",
    skip_all,
    fields(remember_me = input.remember_me),
    err
)]
pub async fn sign_in_email<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    mut input: SignInEmailInput,
    metadata: MetadataConfig,
    request_origin: &str,
) -> Result<SignInResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    let email_config = &config.email_and_password;
    let verification_config = &config.email_verification;

    // ----- Check Configuration
    if !email_config.enabled {
        return Err(AuthrCoreError::AuthenticationDisabled("Sign In"));
    }

    // ----- Normalize and Validate Input
    input.email = input.email.trim().to_lowercase();

    if !ctx.is_email_valid(&input.email) {
        tracing::debug!("Email sign-in rejected: invalid email");
        return Err(AuthrCoreError::InvalidEmail);
    }

    if !ctx.is_password_valid(&input.password) {
        tracing::debug!("Email sign-in rejected: invalid password");
        return Err(AuthrCoreError::InvalidPassword);
    }

    // ----- Find User and Credential Account
    let Some(user) = store.find_user_by_email(&input.email).await? else {
        if let Err(error) = ctx.hash_password(input.password.clone()).await {
            tracing::error!(
                error = %error,
                "Dummy password hashing failed"
            );
        }

        tracing::debug!("Email sign-in failed: user not found");
        return Err(AuthrCoreError::InvalidCredentials);
    };

    let Some(credential) = store
        .find_account_by_provider("credential", &user.id.to_string())
        .await?
    else {
        if let Err(error) = ctx.hash_password(input.password.clone()).await {
            tracing::error!(
                error = %error,
                "Dummy password hashing failed"
            );
        }

        tracing::debug!("Email sign-in failed: credential account not found");
        return Err(AuthrCoreError::InvalidCredentials);
    };

    // ----- Retrieve Password Hash
    let Some(password_hash) = credential.password_hash else {
        if let Err(error) = ctx.hash_password(input.password.clone()).await {
            tracing::error!(
                error = %error,
                "Dummy password hashing failed"
            );
        }

        tracing::debug!("Email sign-in failed: password hash not found");
        return Err(AuthrCoreError::InvalidCredentials);
    };

    // ----- Verify Password
    if !ctx.verify_password(input.password, password_hash).await? {
        tracing::debug!("Email sign-in failed: password mismatch");
        return Err(AuthrCoreError::InvalidCredentials);
    }

    // ----- Check Email Verification
    if verification_config.enabled
        && email_config.require_email_verification
        && !user.email_verified
    {
        if verification_config.send_on_sign_in {
            let Some(sender) = verification_config.sender.as_ref() else {
                return Err(AuthrCoreError::EmailVerificationSenderMissing);
            };

            let token = generate_random_token();

            store
                .create_verification(Verification::new(
                    format!("{VERIFICATION_PREFIX_EMAIL}{token}"),
                    user.id.to_string(),
                    Utc::now() + verification_config.expires_in,
                ))
                .await?;

            let callback_url = input.callback_url.as_deref().unwrap_or("/");

            let verification_url = format!(
                "{}{}/verify-email?token={}&callbackURL={}",
                request_origin, config.base_path, token, callback_url
            );

            sender
                .send_verification(user.clone(), verification_url, token)
                .await
                .map_err(|_| AuthrCoreError::VerificationEmailDeliveryFailed)?;
        }

        tracing::debug!(
            user_id = %user.id,
            "Email sign-in rejected: email not verified"
        );

        return Err(AuthrCoreError::EmailNotVerified);
    }

    // ----- Create Session
    let lifetime = ctx.session_lifetime(input.remember_me);

    let session = store
        .create_session(
            Session::new(user.id, metadata.ip_address, metadata.user_agent),
            lifetime,
        )
        .await?;

    tracing::info!(
        user_id = %user.id,
        session_id = %session.id,
        "User signed in successfully"
    );

    // ----- Build Result
    Ok(SignInResult {
        token: session.token.clone(),
        user,
        session,
        callback_url: input.callback_url,
    })
}
