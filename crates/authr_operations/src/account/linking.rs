use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

use authr_common::types::{Account, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};
use authr_oauth::{
    OAuthLinkTransaction, OAuthTransaction, ProviderUser, TokenResponse, generate_pkce_pair,
};

use crate::utils::{
    get_provider_callback_url, resolve_callback_url, resolve_request_origin, serialize_scopes,
    update_account_tokens, validate_link_session,
};

// -------------------- Constants --------------------

/// Prefix used to identify OAuth account-link verification records.
pub const VERIFICATION_PREFIX_ACCOUNT_LINKING: &str = "oauth:";

// -------------------- Link Social Account --------------------

/// Input for initiating social account linking.
#[derive(Debug, Clone)]
pub struct LinkSocialAccountInput {
    /// ID of the user who owns the account.
    pub user_id: Uuid,
    /// ID of the user's active session.
    pub session_id: Uuid,
    /// ID of the configured OAuth provider.
    pub provider_id: String,
    /// Unvalidated application URL to redirect to after linking.
    pub callback_url: Option<String>,
    /// Request origin used to resolve and validate the callback URL.
    pub request_origin: String,
    /// Override the provider's default OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

/// Result of initiating social account linking.
#[derive(Clone)]
pub struct LinkSocialAccountResult {
    /// URL to which the user should be redirected for authorization.
    pub authorization_url: Url,
    /// Raw browser-binding token to be set in a short-lived cookie.
    pub browser_binding_token: String,
    /// OAuth state, used to construct the cookie name.
    pub state: String,
}

/// # Example
///
/// ```ignore
/// let result = link_social_account(&ctx, LinkSocialAccountInput {
///     user_id,
///     session_id,
///     provider_id: "google".to_owned(),
///     callback_url: Some("https://app.example.com/settings/accounts".to_owned()),
///     request_origin: "https://auth.example.com".to_owned(),
///     scopes: None,
/// }).await?;
/// ```
#[tracing::instrument(
    target = "operations::account::linking::link_social_account",
    skip_all,
    fields(
        user_id = %input.user_id,
        session_id = %input.session_id,
        provider = %input.provider_id
    ),
    err
)]
pub async fn link_social_account<D>(
    ctx: &AuthrContext<D>,
    input: LinkSocialAccountInput,
) -> Result<LinkSocialAccountResult, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let store = ctx.store();
    let config = ctx.config();

    // ----- Validation

    // Config
    if !config.security.account.linking_enabled {
        return Err(AuthrCoreError::FeatureDisabled("Account linking"));
    }

    validate_link_session(ctx, input.user_id, input.session_id).await?;

    // Urls
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let callback_url = resolve_callback_url(ctx, &request_origin, input.callback_url.as_deref())?;
    let provider_callback_url =
        get_provider_callback_url(&request_origin, &ctx.config().base_path, &input.provider_id)?;

    // ----- Find provider
    let provider = config
        .social_providers
        .get(&input.provider_id)
        .ok_or_else(|| AuthrCoreError::ProviderNotFound(input.provider_id.clone()))?;

    let provider_id = provider.id().to_owned();

    // ----- Retrieve OAuth client
    let oauth = ctx
        .oauth2_client(&provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;

    // ----- Generate OAuth credentials
    let state = generate_random_token();
    let (code_challenge, code_verifier) = generate_pkce_pair();

    let nonce = if provider.oidc_config().is_some() {
        Some(generate_random_token())
    } else {
        None
    };

    // ----- Generate browser binding
    let browser_binding_token = generate_random_token();
    let browser_binding_hash = ctx.secrets().hash_session_token(&browser_binding_token);

    // ----- Create authorization URL
    let authorization_url = if let Some(nonce) = nonce.as_deref() {
        let oidc = ctx
            .oidc_client(&provider_id)
            .ok_or(AuthrCoreError::ProviderClientMissing)?;

        oidc.authorization_url_with_scopes(
            &state,
            nonce,
            code_challenge,
            &provider_callback_url,
            input.scopes.as_deref(),
        )
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?
        .url
    } else {
        oauth
            .authorization_url_with_scopes(
                &state,
                code_challenge,
                &provider_callback_url,
                input.scopes.as_deref(),
            )
            .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?
    };

    // ----- Persist OAuth transaction
    let transaction = OAuthTransaction {
        provider_id: provider_id.clone(),
        code_verifier: code_verifier.secret().to_owned(),
        callback_url,
        nonce,
        link: Some(OAuthLinkTransaction {
            user_id: input.user_id,
            session_id: input.session_id,
        }),
        browser_binding_hash,
    };

    let value = serde_json::to_string(&transaction)
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

    store
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_ACCOUNT_LINKING}{state}"),
            value,
            Utc::now() + Duration::minutes(10),
        ))
        .await?;

    tracing::info!(
        provider = %provider_id,
        "OAuth account-link flow initiated successfully"
    );

    Ok(LinkSocialAccountResult {
        authorization_url,
        browser_binding_token,
        state,
    })
}

// -------------------- Unlink Social Account --------------------

/// Input for unlinking a provider account.
#[derive(Debug, Clone)]
pub struct UnlinkAccountInput {
    /// ID of the user who owns the account.
    pub user_id: Uuid,
    /// ID of the linked account.
    pub account_id: String,
}

/// Result of unlinking a provider account.
#[derive(Debug, Clone)]
pub struct UnlinkAccountResult {
    /// Whether the account was successfully deleted.
    pub success: bool,
}

/// Unlinks a provider account from a user.
///
/// Verifies account ownership and, unless configured otherwise, prevents
/// unlinking the user's last authentication account. Returns `success: false`
/// if the account could not be deleted.
///
/// # Example
///
/// ```ignore
/// let result = unlink_account(&ctx, UnlinkAccountInput {
///     user_id,
///     account_id: account_id.to_owned(),
/// }).await?;
///
/// if result.success {
///     // The provider account was unlinked.
/// }
/// ```
#[tracing::instrument(
    target = "operations::account::linking::unlink_account",
    skip_all,
    fields(
        user_id = %input.user_id,
        account_id = %input.account_id
    ),
    err
)]
pub async fn unlink_account<D>(
    ctx: &AuthrContext<D>,
    input: UnlinkAccountInput,
) -> Result<UnlinkAccountResult, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let store = ctx.store();
    let config = ctx.config();

    // ----- Retrieve account
    let account = store
        .find_account_by_id(&input.account_id)
        .await?
        .filter(|account| account.user_id == input.user_id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Validate unlinking policy
    let accounts = store
        .find_accounts_by_user_id(&input.user_id.to_string())
        .await?;

    // TODO: Two concurrent unlink requests could both observe two accounts and then potentially leave the user with none.
    if !config.security.account.allow_unlinking_all && accounts.len() <= 1 {
        return Err(AuthrCoreError::CannotUnlinkLastAccount);
    }

    // ----- Delete account
    let success = store.delete_account_by_id(&account.id.to_string()).await?;

    if success {
        tracing::info!(
            user_id = %input.user_id,
            account_id = %input.account_id,
            "Social account unlinked successfully"
        );
    } else {
        tracing::warn!(
            user_id = %input.user_id,
            account_id = %input.account_id,
            "Social account could not be unlinked"
        );
    }

    Ok(UnlinkAccountResult { success })
}

// -------------------- OAuth Account-Link Callback --------------------

/// Input for processing an OAuth account-link callback.
#[derive(Clone)]
pub struct CallbackLinkSocialAccountInput {
    /// ID of the OAuth provider that handled the authorization request.
    pub provider_id: String,
    /// Authorization code returned by the provider.
    pub code: Option<String>,
    /// Error returned by the provider, if authorization failed.
    pub error: Option<String>,
    /// Optional error description returned by the provider.
    pub error_description: Option<String>,
    /// State originally generated when account linking was initiated.
    pub state: String,
    /// Browser-binding token received from the OAuth initiation cookie.
    pub browser_binding_token: Option<String>,
    /// Origin of the callback request.
    pub request_origin: String,
}

/// Result of processing an OAuth account-link callback.
#[derive(Clone)]
pub enum CallbackLinkSocialAccountResult {
    /// The provider account was successfully linked or updated.
    Linked {
        /// Created or updated linked account.
        account: Account,
        /// Application URL to redirect to after linking.
        callback_url: Option<String>,
    },
    /// The provider rejected or cancelled the authorization request.
    ProviderError {
        /// Application URL to redirect to after the provider error.
        callback_url: Option<String>,
        /// Error returned by the provider.
        error: String,
        /// Optional error description returned by the provider.
        description: Option<String>,
    },
}

/// Validates an OAuth callback and links the provider account to the
/// authenticated local user.
///
/// Validates and consumes the short-lived, browser-bound transaction before
/// exchanging the authorization code. Verifies the linking session and
/// provider identity, then creates or updates the linked account.
///
/// # Example
///
/// ```ignore
/// let result = callback_link_social_account(
///     &ctx,
///     CallbackLinkSocialAccountInput {
///         provider_id: "google".to_owned(),
///         code: Some(authorization_code),
///         error: None,
///         error_description: None,
///         state,
///         browser_binding_token: Some(binding_token),
///         request_origin: "https://auth.example.com".to_owned(),
///     },
/// ).await?;
///
/// if let CallbackLinkSocialAccountResult::Linked { account, callback_url } = result {
///     // Redirect to callback_url when present.
/// }
/// ```
#[tracing::instrument(
    target = "operations::account::linking::callback_link_social_account",
    skip_all,
    fields(provider = %input.provider_id),
    err
)]
pub async fn callback_link_social_account<D>(
    ctx: &AuthrContext<D>,
    input: CallbackLinkSocialAccountInput,
) -> Result<CallbackLinkSocialAccountResult, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let store = ctx.store();
    let config = ctx.config();

    if !config.security.account.linking_enabled {
        return Err(AuthrCoreError::FeatureDisabled("Account linking"));
    }

    // ----- Resolve provider callback URL
    let request_origin = resolve_request_origin(ctx, &input.request_origin)?;
    let provider_callback_url =
        get_provider_callback_url(&request_origin, &ctx.config().base_path, &input.provider_id)?;

    // ----- Retrieve OAuth transaction
    let identifier = format!("{VERIFICATION_PREFIX_ACCOUNT_LINKING}{}", input.state);

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;

    if verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::AccountLinkTransactionExpired);
    }

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| AuthrCoreError::InvalidAccountLinkTransaction)?;

    // ----- Validate transaction
    if transaction.provider_id != input.provider_id {
        return Err(AuthrCoreError::InvalidAccountLinkTransaction);
    }

    let link = transaction
        .link
        .as_ref()
        .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;

    // Copy these IDs so the rest of the operation does not borrow
    // the transaction while moving its other fields.
    let user_id = link.user_id;
    let session_id = link.session_id;

    // ----- Validate browser binding
    let Some(browser_binding_token) = input.browser_binding_token.as_deref() else {
        tracing::warn!("OAuth account-link callback received without browser-binding cookie");

        return Err(AuthrCoreError::InvalidAccountLinkTransaction);
    };

    let browser_binding_hash = ctx.secrets().hash_session_token(browser_binding_token);

    if browser_binding_hash != transaction.browser_binding_hash {
        tracing::warn!("OAuth account-link browser-binding validation failed");

        return Err(AuthrCoreError::InvalidAccountLinkTransaction);
    }

    // ----- Consume transaction
    let Some(consumed_verification) = store.consume_verification(&identifier).await? else {
        return Err(AuthrCoreError::InvalidAccountLinkTransaction);
    };

    if consumed_verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::AccountLinkTransactionExpired);
    }

    tracing::debug!("OAuth account-link transaction consumed successfully");

    // ----- Handle provider authorization error
    if let Some(error) = input.error {
        return Ok(CallbackLinkSocialAccountResult::ProviderError {
            callback_url: transaction.callback_url,
            error,
            description: input.error_description,
        });
    }

    // ----- Validate authorization code
    let code = input
        .code
        .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;

    // ----- Validate linking session
    validate_link_session(ctx, user_id, session_id).await?;

    let user = store
        .find_user_by_id(&user_id.to_string())
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // ----- Exchange authorization code and retrieve provider identity
    let (provider_user, access_token, refresh_token, access_token_expires_at, scope, id_token) =
        if let Some(nonce) = transaction.nonce.as_deref() {
            let oidc = ctx
                .oidc_client(&transaction.provider_id)
                .ok_or(AuthrCoreError::ProviderClientMissing)?;

            let identity = oidc
                .exchange_code(
                    &code,
                    &transaction.code_verifier,
                    &provider_callback_url,
                    nonce,
                )
                .await
                .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

            let claims = identity.claims;

            let provider_user = ProviderUser {
                id: claims.subject,
                name: claims.name,
                email: claims.email,
                image: claims.picture,
                email_verified: claims.email_verified.unwrap_or(false),
            };

            let expires_at = identity.expires_in.map(|seconds| {
                let seconds = seconds.min(i64::MAX as u64) as i64;
                Utc::now() + Duration::seconds(seconds)
            });

            (
                provider_user,
                Some(identity.access_token),
                identity.refresh_token,
                expires_at,
                serialize_scopes(&identity.scopes),
                Some(identity.id_token),
            )
        } else {
            let oauth = ctx
                .oauth2_client(&transaction.provider_id)
                .ok_or(AuthrCoreError::ProviderClientMissing)?;

            let token = oauth
                .exchange_code(&code, &transaction.code_verifier, &provider_callback_url)
                .await
                .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

            let provider_user = oauth
                .get_user_info(token.access_token().secret())
                .await
                .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

            let expires_at = token.expires_in().map(|duration| {
                let seconds = duration.as_secs().min(i64::MAX as u64) as i64;
                Utc::now() + Duration::seconds(seconds)
            });

            let scopes = token.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|scope| scope.as_str().to_owned())
                    .collect::<Vec<_>>()
            });

            (
                provider_user,
                Some(token.access_token().secret().to_owned()),
                token.refresh_token().map(|token| token.secret().to_owned()),
                expires_at,
                scopes.as_deref().and_then(serialize_scopes),
                None,
            )
        };

    // ----- Validate provider identity
    if provider_user.id.is_empty() {
        return Err(AuthrCoreError::InvalidProviderIdentity);
    }

    if let Some(provider_email) = provider_user.email.as_deref() {
        if !config.security.account.allow_different_emails
            && !user
                .email
                .trim()
                .eq_ignore_ascii_case(provider_email.trim())
        {
            return Err(AuthrCoreError::AccountEmailMismatch);
        }
    }

    // ----- Check existing provider account
    let existing = store
        .find_account_by_provider(&transaction.provider_id, &provider_user.id)
        .await?;

    let is_existing = existing.is_some();

    let mut account = match existing {
        Some(account) if account.user_id != user_id => {
            return Err(AuthrCoreError::AccountAlreadyLinked);
        }
        Some(account) => account,
        None => Account::new_social(
            user_id,
            transaction.provider_id.clone(),
            provider_user.id.clone(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
    };

    // ----- Update provider credentials
    update_account_tokens(
        &mut account,
        access_token,
        refresh_token,
        access_token_expires_at,
        None,
        scope,
        id_token,
    );

    // ----- Persist linked account
    let account = if is_existing {
        store
            .update_account(account)
            .await?
            .ok_or(AuthrCoreError::AccountNotFound)?
    } else {
        store.create_account(account).await?
    };

    // ----- Update user information
    if !is_existing && config.security.account.update_user_info_on_link {
        let mut updated_user = user;

        if let Some(name) = provider_user.name {
            updated_user.name = name;
        }

        if let Some(image) = provider_user.image {
            updated_user.image = Some(image);
        }

        store
            .update_user(updated_user)
            .await?
            .ok_or(AuthrCoreError::UserNotFound)?;
    }

    tracing::info!(
        provider = %input.provider_id,
        user_id = %user_id,
        account_id = %account.id,
        updated = is_existing,
        "OAuth account linked successfully"
    );

    Ok(CallbackLinkSocialAccountResult::Linked {
        account,
        callback_url: transaction.callback_url,
    })
}
