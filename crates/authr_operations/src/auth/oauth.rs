use chrono::{Duration, Utc};
use url::Url;

use authr_common::types::{Account, Session, User, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};
use authr_oauth::{
    BasicTokenResponse, OAuthTransaction, PkceCodeVerifier, ProviderUser, TokenResponse,
    generate_pkce_pair,
};

use crate::{
    auth::MetadataConfig,
    utils::{get_provider_callback_url, resolve_request_origin, update_account_tokens},
};

// -------------------- Constants --------------------

/// Prefix used to identify OAuth verification records.
pub const VERIFICATION_PREFIX_OAUTH: &str = "oauth:";

// -------------------- Sign In --------------------

/// Input for initiating social sign-in.
#[derive(Debug, Clone)]
pub struct SignInSocialInput {
    /// ID of the configured OAuth provider.
    pub provider_id: String,
    /// Origin of the request.
    pub request_origin: String,
    /// Application URL to redirect to after authentication.
    pub callback_url: Option<String>,
    /// Override the provider's default OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

/// Result of initiating social sign-in.
#[derive(Clone)]
pub struct SignInSocialResult {
    /// URL to which the user should be redirected for authorization.
    pub authorization_url: Url,
    /// Raw browser-binding token to be set in a short-lived cookie.
    pub browser_binding_token: String,
    /// OAuth state, used to construct the cookie name.
    pub state: String,
}

/// Creates an OAuth authorization URL and persists the transaction.
///
/// Generates PKCE credentials, state, and a browser-binding token.
/// Resolves the application callback URL and constructs the provider
/// callback URL internally.
///
/// # Example
///
/// ```ignore
/// let result = sign_in_social(
///     &ctx,
///     SignInSocialInput {
///         provider_id: "google".to_owned(),
///         request_origin: "https://auth.example.com".to_owned(),
///         callback_url: Some("https://app.example.com/dashboard".to_owned()),
///         scopes: None,
///     },
/// ).await?;
/// ```
#[tracing::instrument(
    target = "operations::auth::oauth::sign_in_social",
    skip_all,
    fields(provider = %input.provider_id),
    err
)]
pub async fn sign_in_social<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: SignInSocialInput,
) -> Result<SignInSocialResult, AuthrCoreError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Validate URLs
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let callback_url =
        crate::utils::resolve_callback_url(ctx, &request_origin, input.callback_url.as_deref())?;
    let provider_callback_url =
        get_provider_callback_url(&request_origin, &config.base_path, &input.provider_id)?;

    // ----- Find provider
    let Some(provider) = config.social_providers.get(&input.provider_id) else {
        return Err(AuthrCoreError::ProviderNotFound(input.provider_id));
    };

    let provider_id = provider.id().to_owned();

    // ----- Retrieve OAuth client
    let oauth = ctx
        .oauth2_client(&provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;

    // ----- Generate OAuth credentials
    let (code_challenge, code_verifier) = generate_pkce_pair();
    let state = generate_random_token();

    let browser_binding_token = generate_random_token();
    let browser_binding_hash = ctx.secrets().hash_session_token(&browser_binding_token);

    // ----- Create authorization URL
    let authorization_url = oauth
        .authorization_url_with_scopes(
            &state,
            code_challenge,
            &provider_callback_url,
            input.scopes.as_deref(),
        )
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

    // ----- Persist OAuth transaction
    let transaction = OAuthTransaction {
        provider_id: provider_id.clone(),
        code_verifier: code_verifier.secret().to_owned(),
        callback_url,
        nonce: None,
        link: None,
        browser_binding_hash,
    };

    let transaction_value = serde_json::to_string(&transaction)
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

    store
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_OAUTH}{state}"),
            transaction_value,
            Utc::now() + Duration::minutes(10),
        ))
        .await?;

    tracing::info!(
        provider = %provider_id,
        "OAuth sign-in initiated successfully"
    );

    Ok(SignInSocialResult {
        authorization_url,
        browser_binding_token,
        state,
    })
}

// -------------------- OAuth Callback --------------------

/// Input for processing an OAuth provider callback.
#[derive(Clone)]
pub struct OAuthCallbackInput {
    /// ID of the OAuth provider.
    pub provider_id: String,
    /// Authorization code returned by the provider.
    pub code: Option<String>,
    /// Error returned by the provider.
    pub error: Option<String>,
    /// Optional error description returned by the provider.
    pub error_description: Option<String>,
    /// State returned by the provider.
    pub state: Option<String>,
    /// Browser-binding token received from the OAuth initiation cookie.
    pub browser_binding_token: Option<String>,
    /// Origin of the callback request.
    pub request_origin: String,
}

/// Result of processing an OAuth callback.
#[derive(Clone)]
pub enum OAuthCallbackResult {
    /// OAuth authentication completed successfully.
    Authenticated {
        /// Application callback URL to redirect to, if supplied.
        callback_url: Option<String>,
        /// Authenticated application user.
        user: User,
        /// Newly created authenticated session.
        session: Session,
    },
    /// The callback should redirect to the application's error page.
    RedirectError {
        /// Error code describing why authentication failed.
        error: String,
        /// Optional error description returned by the provider.
        description: Option<String>,
    },
}

/// Processes an OAuth callback, resolves the application user, and creates
/// an authenticated session.
///
/// Validates the state and browser binding, consumes the OAuth transaction,
/// exchanges the authorization code, and retrieves the provider identity.
/// The caller handles redirects and sets the session cookie on success.
///
/// # Example
///
/// ```ignore
/// let result = callback(
///     &ctx,
///     OAuthCallbackInput {
///         provider_id: "google".to_owned(),
///         code: Some(authorization_code),
///         error: None,
///         error_description: None,
///         state: Some(state),
///         browser_binding_token: Some(binding_token),
///         request_origin: "https://auth.example.com".to_owned(),
///     },
///     metadata,
/// ).await?;
/// ```
#[tracing::instrument(
    target = "operations::auth::oauth::callback",
    skip_all,
    fields(provider = %input.provider_id),
    err
)]
pub async fn callback<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: OAuthCallbackInput,
    metadata: MetadataConfig,
) -> Result<OAuthCallbackResult, AuthrCoreError> {
    let store = ctx.store();

    // ----- Resolve provider callback URL
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let provider_callback_url =
        get_provider_callback_url(&request_origin, &ctx.config().base_path, &input.provider_id)?;

    // ----- Validate state
    let Some(state) = input.state.as_deref() else {
        tracing::warn!("OAuth callback received without state");

        return Ok(redirect_error("state_not_found"));
    };

    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{state}");

    // ----- Retrieve OAuth transaction
    let Some(verification) = store.find_verification_by_identifier(&identifier).await? else {
        tracing::warn!("OAuth state not found or already consumed");

        return Ok(redirect_error("invalid_state"));
    };

    // ----- Validate transaction
    if verification.expires_at <= Utc::now() {
        tracing::warn!("OAuth state has expired");

        return Ok(redirect_error("state_expired"));
    }

    let transaction: OAuthTransaction = match serde_json::from_str(&verification.value) {
        Ok(transaction) => transaction,
        Err(error) => {
            tracing::error!(
                error = %error,
                "Failed to deserialize OAuth transaction"
            );

            return Ok(redirect_error("invalid_state"));
        }
    };

    if transaction.provider_id != input.provider_id {
        tracing::warn!(
            transaction_provider = %transaction.provider_id,
            "OAuth provider mismatch"
        );

        return Ok(redirect_error("provider_mismatch"));
    }

    // ----- Validate browser binding
    let Some(browser_binding_token) = input.browser_binding_token.as_deref() else {
        tracing::warn!("OAuth callback received without browser-binding cookie");

        return Ok(redirect_error("invalid_state"));
    };

    let browser_binding_hash = ctx.secrets().hash_session_token(browser_binding_token);

    if browser_binding_hash != transaction.browser_binding_hash {
        tracing::warn!("OAuth browser-binding validation failed");

        return Ok(redirect_error("invalid_state"));
    }

    // ----- Consume OAuth transaction
    let Some(consumed_verification) = store.consume_verification(&identifier).await? else {
        tracing::warn!("OAuth state was already consumed");

        return Ok(redirect_error("invalid_state"));
    };

    if consumed_verification.expires_at <= Utc::now() {
        tracing::warn!("OAuth state expired before it could be consumed");

        return Ok(redirect_error("state_expired"));
    }

    tracing::debug!("OAuth state consumed successfully");

    // ----- Handle provider authorization error
    if let Some(error) = input.error.as_deref() {
        tracing::warn!(
            oauth_error = %error,
            "OAuth authorization failed"
        );

        return Ok(OAuthCallbackResult::RedirectError {
            error: error.to_owned(),
            description: input.error_description,
        });
    }

    // ----- Validate authorization code
    let Some(code) = input.code else {
        tracing::warn!("OAuth callback received without authorization code");

        return Ok(redirect_error("code_not_found"));
    };

    // ----- Retrieve OAuth client
    let Some(oauth) = ctx.oauth2_client(&input.provider_id) else {
        tracing::error!("OAuth client was not initialized");

        return Ok(redirect_error("provider_not_found"));
    };

    // ----- Restore PKCE verifier
    let code_verifier = PkceCodeVerifier::new(transaction.code_verifier);

    // ----- Exchange authorization code
    let tokens = match oauth
        .exchange_code(&code, code_verifier.secret(), &provider_callback_url)
        .await
    {
        Ok(tokens) => tokens,
        Err(error) => {
            tracing::error!(
                error = %error,
                "OAuth token exchange failed"
            );

            return Ok(redirect_error("token_exchange_failed"));
        }
    };

    tracing::debug!("OAuth token exchange completed successfully");

    // ----- Retrieve provider user
    let provider_user = match oauth.get_user_info(tokens.access_token().secret()).await {
        Ok(user) => user,
        Err(error) => {
            tracing::error!(
                error = %error,
                "Failed to retrieve provider user"
            );

            return Ok(redirect_error("user_info_failed"));
        }
    };

    // ----- Resolve application user
    let user = match resolve_oauth_user(ctx, &input.provider_id, &provider_user, &tokens).await? {
        Ok(user) => user,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "Failed to resolve OAuth user"
            );

            return Ok(redirect_error(&error));
        }
    };

    // ----- Create session
    let lifetime = ctx.session_lifetime(true);

    let session = store
        .create_session(
            Session::new(user.id, metadata.ip_address, metadata.user_agent),
            lifetime,
        )
        .await?;

    tracing::info!(
        user_id = %user.id,
        session_id = %session.id,
        "User signed in successfully through OAuth"
    );

    Ok(OAuthCallbackResult::Authenticated {
        callback_url: transaction.callback_url,
        user,
        session,
    })
}

// -------------------- Helpers --------------------

/// Resolves an OAuth identity to an application user.
///
/// Returns an existing linked user, links the provider to an eligible
/// existing user, or creates a new user and social account. The provider
/// must supply a verified, valid email address when no linked account exists.
///
/// Expected account-resolution failures are returned as error codes;
/// database failures are propagated as `AuthrCoreError`.
async fn resolve_oauth_user<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    provider_id: &str,
    provider_user: &ProviderUser,
    tokens: &BasicTokenResponse,
) -> Result<Result<User, String>, AuthrCoreError> {
    let store = ctx.store();
    let account_cfg = &ctx.config().security.account;

    // ----- Find existing linked account
    if let Some(mut account) = store
        .find_account_by_provider(provider_id, &provider_user.id)
        .await?
    {
        let Some(user) = store.find_user_by_id(&account.user_id.to_string()).await? else {
            return Ok(Err("user_not_found".to_owned()));
        };

        if account_cfg.update_account_on_sign_in {
            let access_token = Some(tokens.access_token().secret().to_owned());

            let refresh_token = tokens
                .refresh_token()
                .map(|token| token.secret().to_owned());

            let access_token_expires_at = tokens.expires_in().map(|duration| {
                let seconds = duration.as_secs().min(i64::MAX as u64) as i64;
                Utc::now() + Duration::seconds(seconds)
            });

            let scope = tokens.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|scope| scope.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            });

            update_account_tokens(
                &mut account,
                access_token,
                refresh_token,
                access_token_expires_at,
                None,
                scope,
                None,
            );

            store
                .update_account(account)
                .await?
                .ok_or(AuthrCoreError::AccountNotFound)?;
        }

        return Ok(Ok(user));
    }

    // ----- Validate provider email
    let Some(email) = provider_user.email.as_deref() else {
        return Ok(Err("email_not_found".to_owned()));
    };

    if !provider_user.email_verified {
        return Ok(Err("email_not_verified".to_owned()));
    }

    let email = email.trim().to_lowercase();

    if !ctx.is_email_valid(&email) {
        return Ok(Err("invalid_email".to_owned()));
    }

    // ----- Extract token data
    let access_token = tokens.access_token().secret().to_owned();

    let refresh_token = tokens
        .refresh_token()
        .map(|token| token.secret().to_owned());

    let expires_at = tokens.expires_in().map(|duration| {
        let seconds = duration.as_secs().min(i64::MAX as u64) as i64;
        Utc::now() + Duration::seconds(seconds)
    });

    let scopes = tokens.scopes().map(|scopes| {
        scopes
            .iter()
            .map(|scope| scope.as_str())
            .collect::<Vec<_>>()
            .join(",")
    });

    // ----- Find or create user and link account
    let user = match store.find_user_by_email(&email).await? {
        Some(user) => {
            let can_implicitly_link = !account_cfg.disable_implicit_linking
                && account_cfg.trusted_providers.contains(provider_id)
                && (!account_cfg.require_local_email_verified || user.email_verified);

            if !can_implicitly_link {
                tracing::warn!(
                    provider = %provider_id,
                    user_id = %user.id,
                    "Implicit OAuth account linking is not allowed"
                );

                return Ok(Err("account_linking_required".to_owned()));
            }

            store
                .create_account(Account::new_social(
                    user.id,
                    provider_id.to_owned(),
                    provider_user.id.clone(),
                    Some(access_token),
                    refresh_token,
                    expires_at,
                    None,
                    scopes,
                    None,
                ))
                .await?;

            tracing::info!(
                provider = %provider_id,
                user_id = %user.id,
                "Implicitly linked OAuth account"
            );

            user
        }
        None => {
            let user = User::new(
                provider_user.name.clone().unwrap_or_default(),
                email,
                true,
                provider_user.image.clone(),
            );

            store
                .create_user_with_social_account(
                    user,
                    provider_id.to_owned(),
                    provider_user.id.clone(),
                    Some(access_token),
                    refresh_token,
                    expires_at,
                    None,
                    scopes,
                    None,
                )
                .await?
        }
    };

    Ok(Ok(user))
}

fn redirect_error(error: &str) -> OAuthCallbackResult {
    OAuthCallbackResult::RedirectError {
        error: error.to_owned(),
        description: None,
    }
}
