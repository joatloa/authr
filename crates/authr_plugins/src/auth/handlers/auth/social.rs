use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract, header, types::BoxBody};
use url::Url;

use authr_core::{
    AuthrDatabase, GlobalContext, crypto::generate_random_token, middleware::get_request_origin,
};
use authr_oauth::{
    OAuthTransaction, PkceCodeVerifier, ProviderUser, TokenResponse, generate_pkce_pair,
};
use utoipa::ToSchema;

use crate::auth::{
    AuthPluginContext,
    cookies::{
        build_oauth_binding_cookie, build_removal_oauth_binding_cookie, build_session_cookie,
        oauth_binding_cookie_name,
    },
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    types::{Account, Session, User, Verification},
    utils::{
        get_provider_callback_url,
        helpers::{serialize_scopes, update_account_tokens},
        request_metadata, resolve_callback_url, session_lifetime, validate_link_session,
    },
};

const VERIFICATION_PREFIX_OAUTH: &str = "oauth:";
const VERIFICATION_PREFIX_ACCOUNT_LINKING: &str = "oauth:";

// -------------------- Social Sign In --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInSocialRequest {
    /// ID of the configured OAuth provider.
    pub provider: String,

    /// Unvalidated application URL to redirect to after authentication.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,

    /// Return the authorization URL without redirecting.
    #[serde(default)]
    pub disable_redirect: bool,

    /// Override the provider's default OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignInSocialResponse {
    pub url: String,
}

#[utoipa::path(
    post,
    path = "/sign-in/social",
    operation_id = "signInSocial",
    tag = "Authentication",
    description = "Initiate OAuth authentication with a configured social provider.",
    request_body = SignInSocialRequest,
    responses(
        (status = 200, description = "Authorization URL returned when redirection is disabled.", body = SignInSocialResponse),
        (status = 302, description = "Redirect to the provider authorization URL.")
    )
)]
#[tracing::instrument(
    name = "auth.sign_in_social",
    skip_all,
    fields(
        provider = %body.provider,
        disable_redirect = body.disable_redirect,
        has_callback_url = body.callback_url.is_some(),
        has_custom_scopes = body.scopes.is_some()
    ),
    err
)]
pub async fn sign_in_social<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignInSocialRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    // ----- Parse request
    let body = body.into_inner();

    // ----- Get context
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    // ----- Resolve callback URLs
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(
        &global_ctx.config,
        &request_origin,
        body.callback_url.as_deref(),
    )?;
    let provider_callback_url = get_provider_callback_url(
        &request_origin,
        &global_ctx.config.base_path,
        &body.provider,
    )?;

    // ----- Initialize provider
    let provider = config
        .social_providers
        .get(&body.provider)
        .ok_or_else(|| ServerError::ProviderNotFound(body.provider.clone()))?;
    let provider_id = provider.id().to_owned();
    let oauth = plugin_ctx
        .oauth2_client(&provider_id)
        .ok_or(ServerError::ProviderClientMissing)?;

    // ----- Create OAuth transaction
    let (code_challenge, code_verifier) = generate_pkce_pair();
    let state = generate_random_token();

    let browser_binding_token = generate_random_token();
    let browser_binding_hash = global_ctx
        .database
        .hash_session_token(&browser_binding_token);

    let authorization_url = oauth
        .authorization_url_with_scopes(
            &state,
            code_challenge,
            &provider_callback_url,
            body.scopes.as_deref(),
        )
        .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

    let transaction = OAuthTransaction {
        provider_id: provider_id.clone(),
        code_verifier: code_verifier.secret().to_owned(),
        callback_url,
        nonce: None,
        link: None,
        browser_binding_hash,
    };

    let transaction_value = serde_json::to_string(&transaction)
        .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

    // ----- Store transaction
    store
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_OAUTH}{state}"),
            transaction_value,
            Utc::now() + Duration::minutes(10),
        ))
        .await?;

    tracing::info!(provider = %provider_id, "OAuth sign-in initiated successfully");

    let binding_cookie = build_oauth_binding_cookie(&state, browser_binding_token);

    // ----- Return authorization URL
    if body.disable_redirect {
        return Ok(HttpResponse::Ok()
            .cookie(binding_cookie)
            .json(SignInSocialResponse {
                url: authorization_url.to_string(),
            }));
    }

    // ----- Redirect to provider
    Ok(HttpResponse::Found()
        .insert_header((header::LOCATION, authorization_url.to_string()))
        .cookie(binding_cookie)
        .finish())
}

// -------------------- OAuth Callback --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct OAuthCallbackPath {
    pub provider: String,
}

#[derive(Debug, Serialize, ToSchema)]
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

#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthSignInCallbackResponse {
    pub status: bool,
    pub user: User,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthLinkCallbackResponse {
    pub status: bool,
    pub accounts: OAuthLinkedAccountResponse,
}

#[utoipa::path(
    get,
    path = "/callback/{provider}",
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
        (status = 302, description = "Redirect after OAuth authentication or account linking.")
    )
)]
#[tracing::instrument(
    name = "auth.oauth_callback",
    skip_all,
    fields(
        provider = %path.provider,
        has_code = query.code.is_some(),
        has_state = query.state.is_some()
    ),
    err
)]
pub async fn callback<D>(
    req: HttpRequest,
    query: extract::Query<OAuthCallbackQuery>,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    path: extract::Path<OAuthCallbackPath>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    // ----- Extract callback parameters
    let provider_id = path.into_inner().provider;
    let query = query.into_inner();

    let state = query
        .state
        .as_deref()
        .ok_or(ServerError::InvalidCallbackUrl)?;

    // ----- Resolve callback URL and request metadata
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let (ip_address, user_agent) = request_metadata(&req);

    let provider_callback_url =
        get_provider_callback_url(&request_origin, &global_ctx.config.base_path, &provider_id)?;

    // ----- Identify callback flow
    let flow = identify_oauth_callback(&global_ctx, state).await?;

    // ----- Extract browser-binding token
    let binding_cookie_name = oauth_binding_cookie_name(state);

    let browser_binding_token = req
        .cookie(&binding_cookie_name)
        .map(|c| c.value().to_owned());

    // ----- Execute callback
    match flow {
        OAuthCallbackFlow::SignIn => {
            handle_oauth_callback(
                &global_ctx,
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
                &global_ctx,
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

async fn handle_oauth_callback<D>(
    global_ctx: &GlobalContext<D>,
    plugin_ctx: &AuthPluginContext,
    provider_id: &str,
    browser_binding_token: Option<&str>,
    query: OAuthCallbackQuery,
    provider_callback_url: &Url,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<HttpResponse<BoxBody>, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let state = query
        .state
        .as_deref()
        .ok_or(ServerError::InvalidCallbackUrl)?;

    let store = &global_ctx.database;

    // ----- Load transaction
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{state}");

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .ok_or(ServerError::InvalidVerificationToken)?;

    // ----- Validate transaction
    if verification.expires_at <= Utc::now() {
        return Err(ServerError::InvalidVerificationToken.into());
    }

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| ServerError::InvalidVerificationToken)?;

    if transaction.provider_id != provider_id {
        return Err(ServerError::InvalidVerificationToken.into());
    }

    // ----- Validate browser binding
    let browser_binding_token =
        browser_binding_token.ok_or(ServerError::InvalidAccountLinkTransaction)?;
    if global_ctx
        .database
        .hash_session_token(browser_binding_token)
        != transaction.browser_binding_hash
    {
        return Err(ServerError::InvalidVerificationToken.into());
    }

    // ----- Consume transaction
    let Some(consumed) = store.consume_verification(&identifier).await? else {
        return Err(ServerError::InvalidVerificationToken.into());
    };
    if consumed.expires_at <= Utc::now() {
        return Err(ServerError::InvalidVerificationToken.into());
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

    // ----- Exchange authorization code
    let code = query.code.ok_or(ServerError::InvalidVerificationToken)?;

    let oauth = plugin_ctx
        .oauth2_client(provider_id)
        .ok_or(ServerError::ProviderClientMissing)?;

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

    // ----- Retrieve provider profile
    let provider_user = match oauth.get_user_info(tokens.access_token().secret()).await {
        Ok(user) => user,
        Err(error) => {
            tracing::error!(error = %error, "Failed to retrieve provider user");
            return Ok(HttpResponse::BadRequest()
                .cookie(build_removal_oauth_binding_cookie(state))
                .json(json!({"error": "user_info_failed"})));
        }
    };

    // ----- Resolve local account configuration
    let account_cfg = &plugin_ctx.config.security.account;

    // ----- Resolve user account
    let user_result: Result<User, String> = if let Some(mut account) = store
        .find_account_by_provider(&provider_id, &provider_user.id)
        .await?
    {
        match store.find_user_by_id(&account.user_id.to_string()).await? {
            None => Err("user_not_found".to_owned()),
            Some(user) => {
                if account_cfg.update_account_on_sign_in {
                    let expires_at = tokens.expires_in().map(|duration| {
                        Utc::now()
                            + Duration::seconds(duration.as_secs().min(i64::MAX as u64) as i64)
                    });

                    let scopes = tokens.scopes().map(|scopes| {
                        scopes
                            .iter()
                            .map(|scope| scope.as_str().to_owned())
                            .collect::<Vec<_>>()
                            .join(",")
                    });

                    update_account_tokens(
                        &mut account,
                        Some(tokens.access_token().secret().to_owned()),
                        tokens
                            .refresh_token()
                            .map(|token| token.secret().to_owned()),
                        expires_at,
                        None,
                        scopes,
                        None,
                    );

                    store
                        .update_account(account)
                        .await?
                        .ok_or(ServerError::AccountNotFound)?;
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

        // ----- Extract provider tokens
        let access_token = tokens.access_token().secret().to_owned();
        let refresh_token = tokens
            .refresh_token()
            .map(|token| token.secret().to_owned());

        let expires_at = tokens.expires_in().map(|duration| {
            Utc::now() + Duration::seconds(duration.as_secs().min(i64::MAX as u64) as i64)
        });

        let scopes = tokens.scopes().map(|scopes| {
            scopes
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>()
                .join(",")
        });

        // ----- Find or create local user
        match store.find_user_by_email(&email).await? {
            // ----- Link to existing user when allowed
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
                            Some(access_token),
                            refresh_token,
                            expires_at,
                            None,
                            scopes,
                            None,
                        ))
                        .await?;

                    tracing::info!(provider = %provider_id, user_id = %user.id, "Implicitly linked OAuth account");

                    Ok(user)
                }
            }

            // ----- Create user for new email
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
                        None,
                    )
                    .await?)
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
            session_lifetime(plugin_ctx.config.security.session.expires_in, true),
        )
        .await?;

    tracing::info!(user_id = %user.id, session_id = %session.id, "User signed in successfully through OAuth");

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
        .json(OAuthSignInCallbackResponse {
            status: true,
            user: user,
        }))
}

async fn handle_account_link_callback<D>(
    global_ctx: &GlobalContext<D>,
    plugin_ctx: &AuthPluginContext,
    provider_id: &str,
    browser_binding_token: Option<&str>,
    query: OAuthCallbackQuery,
    provider_callback_url: &Url,
) -> Result<HttpResponse<BoxBody>, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let state = query
        .state
        .as_deref()
        .ok_or(ServerError::InvalidCallbackUrl)?;

    // ----- Validate account-link transaction
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    // ----- Check account-linking configuration
    if !config.security.account.linking_enabled {
        return Err(ServerError::FeatureDisabled("Account linking").into());
    }

    // ----- Load account-link transaction
    let identifier = format!("{VERIFICATION_PREFIX_ACCOUNT_LINKING}{state}");

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .ok_or(ServerError::InvalidAccountLinkTransaction)?;

    if verification.expires_at <= Utc::now() {
        return Err(ServerError::AccountLinkTransactionExpired.into());
    }

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| ServerError::InvalidAccountLinkTransaction)?;

    if transaction.provider_id != provider_id {
        return Err(ServerError::InvalidAccountLinkTransaction.into());
    }

    let link = transaction
        .link
        .as_ref()
        .ok_or(ServerError::InvalidAccountLinkTransaction)?;

    let user_id = link.user_id;
    let session_id = link.session_id;

    // ----- Validate browser binding
    let browser_binding_token =
        browser_binding_token.ok_or(ServerError::InvalidAccountLinkTransaction)?;
    if global_ctx
        .database
        .hash_session_token(browser_binding_token)
        != transaction.browser_binding_hash
    {
        return Err(ServerError::InvalidAccountLinkTransaction.into());
    }

    // ----- Consume transaction
    let consumed = store
        .consume_verification(&identifier)
        .await?
        .ok_or(ServerError::InvalidAccountLinkTransaction)?;

    if consumed.expires_at <= Utc::now() {
        return Err(ServerError::AccountLinkTransactionExpired.into());
    }

    // ----- Handle provider error
    if let Some(error) = query.error {
        if let Some(callback_url) = transaction.callback_url {
            let mut url = Url::parse(&callback_url).map_err(|_| ServerError::Internal)?;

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
            .json(json!({"error": error, "errorDescription": query.error_description})));
    }

    // ----- Extract authorization code
    let code = query
        .code
        .ok_or(ServerError::InvalidAccountLinkTransaction)?;

    // ----- Validate session and load user
    validate_link_session(store, config, user_id, session_id).await?;

    let user = store
        .find_user_by_id(&user_id.to_string())
        .await?
        .ok_or(ServerError::UserNotFound)?;

    // ----- Exchange code and retrieve provider identity
    let (provider_user, access_token, refresh_token, access_token_expires_at, scope, id_token) =
        if let Some(nonce) = transaction.nonce.as_deref() {
            let identity = plugin_ctx
                .oidc_client(&transaction.provider_id)
                .ok_or(ServerError::ProviderClientMissing)?
                .exchange_code(
                    &code,
                    &transaction.code_verifier,
                    provider_callback_url,
                    nonce,
                )
                .await
                .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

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
                .ok_or(ServerError::ProviderClientMissing)?;

            let tokens = oauth
                .exchange_code(&code, &transaction.code_verifier, provider_callback_url)
                .await
                .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

            let provider_user = oauth
                .get_user_info(tokens.access_token().secret())
                .await
                .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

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
        return Err(ServerError::InvalidProviderIdentity.into());
    }

    if let Some(provider_email) = provider_user.email.as_deref()
        && !config.security.account.allow_different_emails
        && !user
            .email
            .trim()
            .eq_ignore_ascii_case(provider_email.trim())
    {
        return Err(ServerError::AccountEmailMismatch.into());
    }

    // ----- Find existing account
    let existing = store
        .find_account_by_provider(&transaction.provider_id, &provider_user.id)
        .await?;

    let is_existing = existing.is_some();

    // ----- Build account record
    let mut account = match existing {
        Some(account) if account.user_id != user_id => {
            return Err(ServerError::AccountAlreadyLinked.into());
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
            .await?
            .ok_or(ServerError::AccountNotFound)?
    } else {
        store.create_account(account).await?
    };

    // ----- Update profile for newly linked accounts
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
            .ok_or(ServerError::UserNotFound)?;
    }

    // ----- Return redirect or account details
    tracing::info!(provider = %provider_id, user_id = %user_id, account_id = %account.id, updated = is_existing, "OAuth account linked successfully");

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
                scopes: account
                    .scope
                    .as_deref()
                    .map(crate::auth::utils::helpers::parse_scopes),
                created_at: account.created_at,
                updated_at: account.updated_at,
            },
        }))
}

// -------------------- Helpers --------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthCallbackFlow {
    SignIn,
    LinkAccount,
}

pub async fn identify_oauth_callback<D>(
    global_ctx: &GlobalContext<D>,
    state: &str,
) -> Result<OAuthCallbackFlow, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let identifier = format!("oauth:{state}");

    let verification = global_ctx
        .database
        .find_verification_by_identifier(&identifier)
        .await?
        .ok_or(ServerError::InvalidVerificationToken)?;

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| ServerError::InvalidVerificationToken)?;

    if verification.expires_at <= chrono::Utc::now() {
        return Err(ServerError::InvalidVerificationToken.into());
    }

    Ok(if transaction.link.is_some() {
        OAuthCallbackFlow::LinkAccount
    } else {
        OAuthCallbackFlow::SignIn
    })
}
