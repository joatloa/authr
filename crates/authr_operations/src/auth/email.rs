use chrono::Utc;

use authr_common::types::{Session, User, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};

use crate::{
    auth::MetadataConfig,
    email::VERIFICATION_PREFIX_EMAIL,
    utils::{build_verify_email_url, resolve_callback_url, resolve_request_origin},
};

// -------------------- Sign Up --------------------

/// Input for registering a user with email and password.
#[derive(Clone)]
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
    /// Origin of the request.
    pub request_origin: String,
    /// URL to use for the email verification callback.
    pub callback_url: Option<String>,
}

/// Result of a successful email registration.
#[derive(Clone)]
pub struct SignUpResult {
    /// Raw session token, if the user was automatically signed in.
    pub token: Option<String>,
    /// The registered user.
    pub user: User,
    /// Created session, if the user was automatically signed in.
    pub session: Option<Session>,
}

/// Registers a user with email and password.
///
/// Validates the input, creates the user and credential account, and sends
/// a verification email when required by configuration. Automatically signs
/// in the user when enabled and email verification is not required.
///
/// Existing email addresses may receive a generic response to prevent
/// account enumeration, depending on the authentication configuration.
///
/// # Example
///
/// ```ignore
/// let result = sign_up(
///     &ctx,
///     SignUpInput {
///         email: "user@example.com".to_owned(),
///         password: "secure-password".to_owned(),
///         name: "Example User".to_owned(),
///         image: None,
///         remember_me: true,
///         request_origin: "https://auth.example.com".to_owned(),
///         callback_url: Some("https://app.example.com/verify".to_owned()),
///     },
///     metadata
/// ).await?;
/// ```
#[tracing::instrument(
    target = "operations::auth::email::sign_up",
    skip_all,
    fields(
        remember_me = input.remember_me,
        auto_sign_in = ctx.config().authentication.email_and_password.auto_sign_in
    ),
    err
)]
pub async fn sign_up<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    mut input: SignUpInput,
    metadata: MetadataConfig,
) -> Result<SignUpResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    let email_and_password_cfg = &config.authentication.email_and_password;
    let email_verification_cfg = &config.authentication.email_verification;

    // ----- Validation

    // Configuration
    if !email_and_password_cfg.enabled || email_and_password_cfg.disable_sign_up {
        return Err(AuthrCoreError::FeatureDisabled("Sign up"));
    }

    // Urls
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let callback_url = resolve_callback_url(ctx, &request_origin, input.callback_url.as_deref())?;

    // Input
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
        email_verification_cfg.enabled && email_and_password_cfg.require_email_verification;

    let should_return_generic_duplicate_response =
        require_email_verification || !email_and_password_cfg.auto_sign_in;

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
        if email_verification_cfg.send_on_sign_up {
            let Some(sender) = email_verification_cfg.sender.as_ref() else {
                return Err(AuthrCoreError::EmailVerificationSenderMissing);
            };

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

            if sender
                .send_verification(user.clone(), verification_url, token.clone())
                .await
                .is_err()
            {
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await?;

                return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
            }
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
    if !email_and_password_cfg.auto_sign_in {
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

/// Input for signing in with email and password.
#[derive(Clone)]
pub struct SignInEmailInput {
    /// Email address associated with the account.
    pub email: String,
    /// Account password.
    pub password: String,
    /// Whether the session should be remembered.
    pub remember_me: bool,
    /// Origin of the request.
    pub request_origin: String,
    /// Optional URL to redirect to after signing in.
    pub callback_url: Option<String>,
}

/// Result of a successful email sign-in.
#[derive(Clone)]
pub struct SignInResult {
    /// Raw session token.
    pub token: String,
    /// Authenticated user.
    pub user: User,
    /// Created session.
    pub session: Session,
    /// Optional callback URL supplied with the sign-in request.
    pub callback_url: Option<String>,
}

/// Authenticates a user with email and password.
///
/// Validates the credentials and checks email verification requirements.
/// If verification is required and the email is unverified, sends a
/// verification email when configured and returns an error. Otherwise,
/// creates a session using the requested session lifetime.
///
/// # Example
///
/// ```ignore
/// let result = sign_in_email(
///     &ctx,
///     SignInEmailInput {
///         email: "user@example.com".to_owned(),
///         password: "secure-password".to_owned(),
///         remember_me: true,
///         request_origin: "https://auth.example.com".to_owned(),
///         callback_url: Some("https://app.example.com/dashboard".to_owned()),
///     },
///     metadata
/// ).await?;
/// ```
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
) -> Result<SignInResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    let email_and_password_cfg = &config.authentication.email_and_password;
    let email_verification_cfg = &config.authentication.email_verification;

    // ----- Validation

    // Configuration
    if !email_and_password_cfg.enabled {
        return Err(AuthrCoreError::FeatureDisabled("Sign in"));
    }

    // Urls
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let callback_url = resolve_callback_url(ctx, &request_origin, input.callback_url.as_deref())?;

    // Input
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
    if email_verification_cfg.enabled
        && email_and_password_cfg.require_email_verification
        && !user.email_verified
    {
        if email_verification_cfg.send_on_sign_in {
            let Some(sender) = email_verification_cfg.sender.as_ref() else {
                return Err(AuthrCoreError::EmailVerificationSenderMissing);
            };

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

            if sender
                .send_verification(user.clone(), verification_url, token.clone())
                .await
                .is_err()
            {
                store
                    .delete_verifications_by_identifier(&identifier)
                    .await?;

                return Err(AuthrCoreError::VerificationEmailDeliveryFailed);
            }
        }

        tracing::debug!(
            user_id = %user.id,
            "Email sign-in rejected: email not verified"
        );

        return Err(AuthrCoreError::EmailNotVerified);
    }

    // ----- Create Session
    let session_lifetime = ctx.session_lifetime(input.remember_me);

    let session = store
        .create_session(
            Session::new(user.id, metadata.ip_address, metadata.user_agent),
            session_lifetime,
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
        callback_url,
    })
}
