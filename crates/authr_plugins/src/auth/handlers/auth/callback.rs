use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, StatusCode, extract, header, types::BoxBody};
use url::Url;
use utoipa::ToSchema;

use authr_core::{AuthrConfig, AuthrStore, middleware::get_request_origin};
use authr_oauth::{OAuthTransaction, PkceCodeVerifier, ProviderUser, TokenResponse};

use super::VERIFICATION_PREFIX_OAUTH;
use crate::auth::{
    AuthPluginContext,
    cookies::{
        build_removal_oauth_binding_cookie, build_session_cookie, oauth_binding_cookie_name,
    },
    database::operations::AuthDatabaseOperations,
    handlers::{ErrorResponse, types::impl_auth_error_response},
    types::{Account, Session, User},
    utils::{
        get_provider_callback_url, parse_scopes, request_metadata, serialize_scopes,
        session_lifetime, update_account_tokens, validate_link_session,
    },
};

// -------------------- Constants --------------------

pub const OAUTH_CALLBACK_PATH: &str = "/callback/{provider}";

// -------------------- Types --------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthCallbackFlow {
    SignIn,
    LinkAccount,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct OAuthCallbackPath {
    pub provider: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OAuthLinkedAccountResponse {
    pub id: String,
    pub provider_id: String,
    pub account_id: String,
    pub user_id: String,
    pub scopes: Option<Vec<String>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct OAuthSignInCallbackResponse {
    pub status: bool,
    pub user: User,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct OAuthLinkCallbackResponse {
    pub status: bool,
    pub accounts: OAuthLinkedAccountResponse,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize, thiserror::Error)]
pub enum OAuthCallbackError {
    #[error("Invalid OAuth callback URL")]
    InvalidCallbackUrl,
    #[error("Invalid request origin")]
    InvalidRequestOrigin,
    #[error("Invalid or expired verification token")]
    InvalidVerificationToken,
    #[error("Invalid account linking transaction")]
    InvalidAccountLinkTransaction,
    #[error("Account linking transaction has expired")]
    AccountLinkTransactionExpired,
    #[error("Account linking is disabled")]
    AccountLinkingDisabled,
    #[error("Provider client not found")]
    ProviderClientMissing,
    #[error("A database operation failed")]
    DatabaseError,
    #[error("OAuth provider operation failed")]
    OAuthOperationFailed,
    #[error("User not found")]
    UserNotFound,
    #[error("Account not found")]
    AccountNotFound,
    #[error("Invalid provider identity")]
    InvalidProviderIdentity,
    #[error("Provider email does not match the user's email")]
    AccountEmailMismatch,
    #[error("Account is already linked to another user")]
    AccountAlreadyLinked,
    #[error("Failed to process the OAuth callback redirect")]
    CallbackRedirectFailed,
}

impl OAuthCallbackError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidCallbackUrl
            | Self::InvalidRequestOrigin
            | Self::InvalidVerificationToken
            | Self::InvalidAccountLinkTransaction
            | Self::AccountLinkTransactionExpired
            | Self::InvalidProviderIdentity
            | Self::AccountEmailMismatch => StatusCode::BAD_REQUEST,

            Self::AccountLinkingDisabled => StatusCode::FORBIDDEN,

            Self::UserNotFound | Self::AccountNotFound => StatusCode::NOT_FOUND,

            Self::AccountAlreadyLinked => StatusCode::CONFLICT,

            Self::ProviderClientMissing | Self::DatabaseError | Self::CallbackRedirectFailed => {
                StatusCode::INTERNAL_SERVER_ERROR
            }

            Self::OAuthOperationFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl_auth_error_response!(OAuthCallbackError);

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = OAUTH_CALLBACK_PATH,
    operation_id = "oauthCallback",
    tag = "Authentication",
    description = "Handle the OAuth provider callback and complete authentication or account linking.",
    params(
        ("provider" = String, Path, description = "OAuth provider identifier."),
        ("code" = Option<String>, Query, description = "Authorization code returned by the provider."),
        ("error" = Option<String>, Query, description = "OAuth authorization error."),
        ("error_description" = Option<String>, Query, description = "OAuth authorization error description."),
        ("state" = Option<String>, Query, description = "OAuth state parameter.")
    ),
    responses(
        (status = 200, description = "OAuth authentication completed.", body = OAuthSignInCallbackResponse),
        (status = 200, description = "OAuth account linked successfully.", body = OAuthLinkCallbackResponse),
        (status = 302, description = "Redirect after OAuth authentication or account linking."),
        (status = 400, description = "The callback parameters, transaction, provider identity, or email are invalid.", body = ErrorResponse),
        (status = 403, description = "Account linking is disabled.", body = ErrorResponse),
        (status = 404, description = "The user or account was not found.", body = ErrorResponse),
        (status = 409, description = "The provider account is already linked to another user.", body = ErrorResponse),
        (status = 500, description = "A database operation or callback redirect failed.", body = ErrorResponse),
        (status = 502, description = "An OAuth provider operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(
    name = "oauth_callback",
    skip_all,
    fields(
        provider = %path.provider,
        has_code = query.code.is_some(),
        has_state = query.state.is_some()
    ),
    err
)]
pub async fn callback<P>(
    req: HttpRequest,
    query: extract::Query<OAuthCallbackQuery>,
    store: extract::Data<AuthrStore<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    path: extract::Path<OAuthCallbackPath>,
) -> Result<HttpResponse, OAuthCallbackError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    // ----- Extract callback parameters
    let provider_id = path.into_inner().provider;
    let query = query.into_inner();

    tracing::debug!(%provider_id, "Extracted OAuth provider ID");

    let state = query
        .state
        .as_deref()
        .ok_or(OAuthCallbackError::InvalidCallbackUrl)?;

    // ----- Resolve callback URL and request metadata
    let request_origin =
        get_request_origin(&req).ok_or(OAuthCallbackError::InvalidRequestOrigin)?;

    let (ip_address, user_agent) = request_metadata(&req);

    let provider_callback_url =
        get_provider_callback_url(&request_origin, &authr_cfg.base_path, &provider_id)
            .map_err(|_| OAuthCallbackError::InvalidCallbackUrl)?;

    // ----- Identify callback flow
    let flow = identify_oauth_callback(&store, state).await?;

    // ----- Extract browser-binding token
    let binding_cookie_name = oauth_binding_cookie_name(state);

    let browser_binding_token = req
        .cookie(&binding_cookie_name)
        .map(|cookie| cookie.value().to_owned());

    // ----- Execute callback
    match flow {
        OAuthCallbackFlow::SignIn => {
            handle_oauth_callback(
                &store,
                &plugin_ctx,
                &provider_id,
                browser_binding_token.as_deref(),
                query,
                &provider_callback_url,
                ip_address,
                user_agent,
            )
            .await
        }
        OAuthCallbackFlow::LinkAccount => {
            handle_account_link_callback(
                &store,
                &plugin_ctx,
                &provider_id,
                browser_binding_token.as_deref(),
                query,
                &provider_callback_url,
            )
            .await
        }
    }
}

// -------------------- OAuth Sign In Callback --------------------

async fn handle_oauth_callback<P>(
    store: &AuthrStore<P>,
    plugin_ctx: &AuthPluginContext,
    provider_id: &str,
    browser_binding_token: Option<&str>,
    query: OAuthCallbackQuery,
    provider_callback_url: &Url,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<HttpResponse<BoxBody>, OAuthCallbackError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    let state = query
        .state
        .as_deref()
        .ok_or(OAuthCallbackError::InvalidCallbackUrl)?;

    // ----- Load transaction
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{state}");

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?
        .ok_or(OAuthCallbackError::InvalidVerificationToken)?;

    // ----- Validate transaction
    if verification.expires_at <= Utc::now() {
        return Err(OAuthCallbackError::InvalidVerificationToken);
    }

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| OAuthCallbackError::InvalidVerificationToken)?;

    if transaction.provider_id != provider_id {
        return Err(OAuthCallbackError::InvalidVerificationToken);
    }

    // ----- Validate browser binding
    let browser_binding_token =
        browser_binding_token.ok_or(OAuthCallbackError::InvalidAccountLinkTransaction)?;

    if !store
        .verify_session_token(browser_binding_token, &transaction.browser_binding_hash)
        .map_err(|_| OAuthCallbackError::DatabaseError)?
    {
        return Err(OAuthCallbackError::InvalidVerificationToken);
    }

    // ----- Consume transaction
    let Some(consumed) = store
        .consume_verification(&identifier)
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?
    else {
        return Err(OAuthCallbackError::InvalidVerificationToken);
    };

    if consumed.expires_at <= Utc::now() {
        return Err(OAuthCallbackError::InvalidVerificationToken);
    }

    // ----- Handle provider error
    if let Some(error) = query.error {
        return Ok(HttpResponse::BadRequest()
            .cookie(build_removal_oauth_binding_cookie(state))
            .json(json!({
                "error": error,
                "errorDescription": query.error_description,
            })));
    }

    // ----- Resolve provider configuration
    let provider = plugin_ctx
        .config
        .social_providers
        .get(provider_id)
        .ok_or(OAuthCallbackError::ProviderClientMissing)?;

    let provider_uses_oidc = provider.oidc_config().is_some();

    // Prevent switching between OIDC and generic OAuth transactions.
    if provider_uses_oidc != transaction.nonce.is_some() {
        return Err(OAuthCallbackError::InvalidVerificationToken);
    }

    // ----- Exchange authorization code and retrieve provider identity
    let code = query
        .code
        .ok_or(OAuthCallbackError::InvalidVerificationToken)?;

    let (provider_user, access_token, refresh_token, expires_at, scopes, id_token) =
        if provider_uses_oidc {
            let nonce = transaction
                .nonce
                .as_deref()
                .ok_or(OAuthCallbackError::InvalidVerificationToken)?;

            let identity = plugin_ctx
                .oidc_client(provider_id)
                .ok_or(OAuthCallbackError::ProviderClientMissing)?
                .exchange_code(
                    &code,
                    &transaction.code_verifier,
                    provider_callback_url,
                    nonce,
                )
                .await
                .map_err(|_| OAuthCallbackError::OAuthOperationFailed)?;

            let claims = identity.claims;

            let provider_user = ProviderUser {
                id: claims.subject,
                name: claims.name,
                email: claims.email,
                image: claims.picture,
                email_verified: claims.email_verified.unwrap_or(false),
            };

            let expires_at = identity.expires_in.map(|duration| {
                Utc::now() + Duration::seconds(duration.min(i64::MAX as u64) as i64)
            });

            (
                provider_user,
                identity.access_token,
                identity.refresh_token,
                expires_at,
                serialize_scopes(&identity.scopes),
                Some(identity.id_token),
            )
        } else {
            let oauth = plugin_ctx
                .oauth2_client(provider_id)
                .ok_or(OAuthCallbackError::ProviderClientMissing)?;

            let verifier = PkceCodeVerifier::new(transaction.code_verifier);

            let tokens = match oauth
                .exchange_code(&code, verifier.secret(), provider_callback_url)
                .await
            {
                Ok(tokens) => tokens,
                Err(error) => {
                    tracing::error!(error = %error, "OAuth token exchange failed");

                    return Ok(HttpResponse::BadRequest()
                        .cookie(build_removal_oauth_binding_cookie(state))
                        .json(json!({"error": "token_exchange_failed"})));
                }
            };

            let provider_user = match oauth.get_user_info(tokens.access_token().secret()).await {
                Ok(user) => user,
                Err(error) => {
                    tracing::error!(error = %error, "Failed to retrieve provider user");

                    return Ok(HttpResponse::BadRequest()
                        .cookie(build_removal_oauth_binding_cookie(state))
                        .json(json!({"error": "user_info_failed"})));
                }
            };

            let expires_at = tokens.expires_in().map(|duration| {
                Utc::now() + Duration::seconds(duration.as_secs().min(i64::MAX as u64) as i64)
            });

            let scopes = tokens.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|scope| scope.as_str().to_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            });

            (
                provider_user,
                tokens.access_token().secret().to_owned(),
                tokens
                    .refresh_token()
                    .map(|token| token.secret().to_owned()),
                expires_at,
                scopes,
                None,
            )
        };

    // ----- Resolve local account configuration
    let account_cfg = &plugin_ctx.config.security.account;

    // ----- Resolve user account
    let user_result: Result<User, String> = if let Some(mut account) = store
        .find_account_by_provider(provider_id, &provider_user.id)
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?
    {
        match store
            .find_user_by_id(&account.user_id.to_string())
            .await
            .map_err(|_| OAuthCallbackError::DatabaseError)?
        {
            None => Err("user_not_found".to_owned()),
            Some(user) => {
                if account_cfg.update_account_on_sign_in {
                    update_account_tokens(
                        &mut account,
                        Some(access_token.clone()),
                        refresh_token.clone(),
                        expires_at,
                        None,
                        scopes.clone(),
                        id_token.clone(),
                    );

                    store
                        .update_account(account)
                        .await
                        .map_err(|_| OAuthCallbackError::DatabaseError)?
                        .ok_or(OAuthCallbackError::AccountNotFound)?;
                }

                Ok(user)
            }
        }
    } else {
        // ----- Validate provider email
        let Some(email) = provider_user.email.as_deref() else {
            return Ok(HttpResponse::BadRequest()
                .cookie(build_removal_oauth_binding_cookie(state))
                .json(json!({"error": "email_not_found"})));
        };

        if !provider_user.email_verified {
            return Ok(HttpResponse::BadRequest()
                .cookie(build_removal_oauth_binding_cookie(state))
                .json(json!({"error": "email_not_verified"})));
        }

        let email = email.trim().to_lowercase();

        if !plugin_ctx.is_email_valid(&email) {
            return Ok(HttpResponse::BadRequest()
                .cookie(build_removal_oauth_binding_cookie(state))
                .json(json!({"error": "invalid_email"})));
        }

        // ----- Find or create local user
        match store
            .find_user_by_email(&email)
            .await
            .map_err(|_| OAuthCallbackError::DatabaseError)?
        {
            Some(user) => {
                let can_link = !account_cfg.disable_implicit_linking
                    && account_cfg.trusted_providers.contains(provider_id)
                    && (!account_cfg.require_local_email_verified || user.email_verified);

                if !can_link {
                    Err("account_linking_required".to_owned())
                } else {
                    store
                        .create_account(Account::new_social(
                            user.id,
                            provider_id.to_string(),
                            provider_user.id.clone(),
                            Some(access_token.clone()),
                            refresh_token.clone(),
                            expires_at,
                            None,
                            scopes.clone(),
                            id_token.clone(),
                        ))
                        .await
                        .map_err(|_| OAuthCallbackError::DatabaseError)?;

                    tracing::info!(
                        provider = %provider_id,
                        user_id = %user.id,
                        "Implicitly linked OAuth account"
                    );

                    Ok(user)
                }
            }
            None => {
                let user = User::new(
                    provider_user.name.clone().unwrap_or_default(),
                    email,
                    true,
                    provider_user.image.clone(),
                );

                Ok(store
                    .create_user_with_social_account(
                        user,
                        provider_id.to_string(),
                        provider_user.id.clone(),
                        Some(access_token),
                        refresh_token,
                        expires_at,
                        None,
                        scopes,
                        id_token,
                    )
                    .await
                    .map_err(|_| OAuthCallbackError::DatabaseError)?)
            }
        }
    };

    // ----- Handle account resolution result
    let user = match user_result {
        Ok(user) => user,
        Err(error) => {
            return Ok(HttpResponse::BadRequest()
                .cookie(build_removal_oauth_binding_cookie(state))
                .json(json!({"error": error})));
        }
    };

    // ----- Create session
    let session = store
        .create_session(
            Session::new(user.id, ip_address, user_agent),
            session_lifetime(&plugin_ctx.config, true),
        )
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?;

    tracing::info!(
        user_id = %user.id,
        session_id = %session.id,
        "User signed in successfully through OAuth"
    );

    // ----- Build callback response
    let mut response = if let Some(callback_url) = transaction.callback_url {
        let mut response = HttpResponse::Found();
        response.append_header((header::LOCATION, callback_url));
        response
    } else {
        HttpResponse::Ok()
    };

    Ok(response
        .cookie(build_session_cookie(&session))
        .cookie(build_removal_oauth_binding_cookie(state))
        .json(OAuthSignInCallbackResponse { status: true, user }))
}

// -------------------- OAuth Account Link Callback --------------------

async fn handle_account_link_callback<P>(
    store: &AuthrStore<P>,
    plugin_ctx: &AuthPluginContext,
    provider_id: &str,
    browser_binding_token: Option<&str>,
    query: OAuthCallbackQuery,
    provider_callback_url: &Url,
) -> Result<HttpResponse<BoxBody>, OAuthCallbackError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    let plugin_cfg = &plugin_ctx.config;

    let state = query
        .state
        .as_deref()
        .ok_or(OAuthCallbackError::InvalidCallbackUrl)?;

    // ----- Check account-linking configuration
    if !plugin_cfg.security.account.linking_enabled {
        return Err(OAuthCallbackError::AccountLinkingDisabled);
    }

    // ----- Load account-link transaction
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{state}");

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?
        .ok_or(OAuthCallbackError::InvalidAccountLinkTransaction)?;

    if verification.expires_at <= Utc::now() {
        return Err(OAuthCallbackError::AccountLinkTransactionExpired);
    }

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| OAuthCallbackError::InvalidAccountLinkTransaction)?;

    if transaction.provider_id != provider_id {
        return Err(OAuthCallbackError::InvalidAccountLinkTransaction);
    }

    let link = transaction
        .link
        .as_ref()
        .ok_or(OAuthCallbackError::InvalidAccountLinkTransaction)?;

    let user_id = link.user_id;
    let session_id = link.session_id;

    // ----- Validate browser binding
    let browser_binding_token =
        browser_binding_token.ok_or(OAuthCallbackError::InvalidAccountLinkTransaction)?;

    if !store
        .verify_session_token(browser_binding_token, &transaction.browser_binding_hash)
        .map_err(|_| OAuthCallbackError::DatabaseError)?
    {
        return Err(OAuthCallbackError::InvalidAccountLinkTransaction);
    }

    // ----- Consume transaction
    let consumed = store
        .consume_verification(&identifier)
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?
        .ok_or(OAuthCallbackError::InvalidAccountLinkTransaction)?;

    if consumed.expires_at <= Utc::now() {
        return Err(OAuthCallbackError::AccountLinkTransactionExpired);
    }

    // ----- Handle provider error
    if let Some(error) = query.error {
        if let Some(callback_url) = transaction.callback_url {
            let mut url = Url::parse(&callback_url)
                .map_err(|_| OAuthCallbackError::CallbackRedirectFailed)?;

            url.query_pairs_mut().append_pair("error", &error);

            if let Some(description) = query.error_description.as_deref() {
                url.query_pairs_mut()
                    .append_pair("error_description", description);
            }

            return Ok(HttpResponse::Found()
                .cookie(build_removal_oauth_binding_cookie(state))
                .insert_header((header::LOCATION, url.to_string()))
                .finish());
        }

        return Ok(HttpResponse::BadRequest()
            .cookie(build_removal_oauth_binding_cookie(state))
            .json(json!({
                "error": error,
                "errorDescription": query.error_description
            })));
    }

    // ----- Extract authorization code
    let code = query
        .code
        .ok_or(OAuthCallbackError::InvalidAccountLinkTransaction)?;

    // ----- Validate session and load user
    validate_link_session(store, plugin_cfg, user_id, session_id)
        .await
        .map_err(|_| OAuthCallbackError::InvalidAccountLinkTransaction)?;

    let user = store
        .find_user_by_id(&user_id.to_string())
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?
        .ok_or(OAuthCallbackError::UserNotFound)?;

    // ----- Exchange code and retrieve provider identity
    let (provider_user, access_token, refresh_token, access_token_expires_at, scope, id_token) =
        if let Some(nonce) = transaction.nonce.as_deref() {
            let identity = plugin_ctx
                .oidc_client(&transaction.provider_id)
                .ok_or(OAuthCallbackError::ProviderClientMissing)?
                .exchange_code(
                    &code,
                    &transaction.code_verifier,
                    provider_callback_url,
                    nonce,
                )
                .await
                .map_err(|_| OAuthCallbackError::OAuthOperationFailed)?;

            let claims = identity.claims;

            let provider_user = ProviderUser {
                id: claims.subject,
                name: claims.name,
                email: claims.email,
                image: claims.picture,
                email_verified: claims.email_verified.unwrap_or(false),
            };

            let expires_at = identity
                .expires_in
                .map(|seconds| Utc::now() + Duration::seconds(seconds.min(i64::MAX as u64) as i64));

            (
                provider_user,
                Some(identity.access_token),
                identity.refresh_token,
                expires_at,
                serialize_scopes(&identity.scopes),
                Some(identity.id_token),
            )
        } else {
            let oauth = plugin_ctx
                .oauth2_client(&transaction.provider_id)
                .ok_or(OAuthCallbackError::ProviderClientMissing)?;

            let tokens = oauth
                .exchange_code(&code, &transaction.code_verifier, provider_callback_url)
                .await
                .map_err(|_| OAuthCallbackError::OAuthOperationFailed)?;

            let provider_user = oauth
                .get_user_info(tokens.access_token().secret())
                .await
                .map_err(|_| OAuthCallbackError::OAuthOperationFailed)?;

            let expires_at = tokens.expires_in().map(|duration| {
                Utc::now() + Duration::seconds(duration.as_secs().min(i64::MAX as u64) as i64)
            });

            let scopes = tokens.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|scope| scope.as_str().to_owned())
                    .collect::<Vec<_>>()
            });

            (
                provider_user,
                Some(tokens.access_token().secret().to_owned()),
                tokens
                    .refresh_token()
                    .map(|token| token.secret().to_owned()),
                expires_at,
                scopes.as_deref().and_then(|scopes| {
                    if scopes.is_empty() {
                        None
                    } else {
                        Some(scopes.join(" "))
                    }
                }),
                None,
            )
        };

    // ----- Validate provider identity
    if provider_user.id.is_empty() {
        return Err(OAuthCallbackError::InvalidProviderIdentity);
    }

    if let Some(provider_email) = provider_user.email.as_deref()
        && !plugin_cfg.security.account.allow_different_emails
        && !user
            .email
            .trim()
            .eq_ignore_ascii_case(provider_email.trim())
    {
        return Err(OAuthCallbackError::AccountEmailMismatch);
    }

    // ----- Find existing account
    let existing = store
        .find_account_by_provider(&transaction.provider_id, &provider_user.id)
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?;

    let is_existing = existing.is_some();

    // ----- Build account record
    let mut account = match existing {
        Some(account) if account.user_id != user_id => {
            return Err(OAuthCallbackError::AccountAlreadyLinked);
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

    // ----- Apply provider tokens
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
            .await
            .map_err(|_| OAuthCallbackError::DatabaseError)?
            .ok_or(OAuthCallbackError::AccountNotFound)?
    } else {
        store
            .create_account(account)
            .await
            .map_err(|_| OAuthCallbackError::DatabaseError)?
    };

    // ----- Update profile for newly linked accounts
    if !is_existing && plugin_cfg.security.account.update_user_info_on_link {
        let mut updated_user = user;

        if let Some(name) = provider_user.name {
            updated_user.name = name;
        }

        if let Some(image) = provider_user.image {
            updated_user.image = Some(image);
        }

        store
            .update_user(updated_user)
            .await
            .map_err(|_| OAuthCallbackError::DatabaseError)?
            .ok_or(OAuthCallbackError::UserNotFound)?;
    }

    // ----- Return redirect or account details
    tracing::info!(
        provider = %provider_id,
        user_id = %user_id,
        account_id = %account.id,
        updated = is_existing,
        "OAuth account linked successfully"
    );

    if let Some(callback_url) = transaction.callback_url {
        return Ok(HttpResponse::Found()
            .insert_header((header::LOCATION, callback_url))
            .cookie(build_removal_oauth_binding_cookie(state))
            .finish());
    }

    Ok(HttpResponse::Ok()
        .cookie(build_removal_oauth_binding_cookie(state))
        .json(OAuthLinkCallbackResponse {
            status: true,
            accounts: OAuthLinkedAccountResponse {
                id: account.id.to_string(),
                provider_id: account.provider_id,
                account_id: account.account_id,
                user_id: account.user_id.to_string(),
                scopes: account.scope.as_deref().map(parse_scopes),
                created_at: account.created_at,
                updated_at: account.updated_at,
            },
        }))
}

// -------------------- Helpers --------------------

pub async fn identify_oauth_callback<P>(
    store: &AuthrStore<P>,
    state: &str,
) -> Result<OAuthCallbackFlow, OAuthCallbackError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{state}");

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await
        .map_err(|_| OAuthCallbackError::DatabaseError)?
        .ok_or(OAuthCallbackError::InvalidVerificationToken)?;

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| OAuthCallbackError::InvalidVerificationToken)?;

    if verification.expires_at <= Utc::now() {
        return Err(OAuthCallbackError::InvalidVerificationToken);
    }

    Ok(if transaction.link.is_some() {
        OAuthCallbackFlow::LinkAccount
    } else {
        OAuthCallbackFlow::SignIn
    })
}
