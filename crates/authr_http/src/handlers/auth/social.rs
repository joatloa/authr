use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract, header, types::BoxBody};
use url::Url;

use authr_common::types::{Account, Session, User, Verification};
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};
use authr_oauth::{
    OAuthTransaction, PkceCodeVerifier, ProviderUser, TokenResponse, generate_pkce_pair,
};

use crate::{
    cookies::{
        build_oauth_binding_cookie, build_removal_oauth_binding_cookie, build_session_cookie,
        oauth_binding_cookie_name,
    },
    error::ServerError,
    middleware::origin::get_request_origin,
    utils::{
        helpers::{
            get_provider_callback_url, serialize_scopes, update_account_tokens,
            validate_link_session,
        },
        request_metadata, resolve_callback_url,
    },
};

const VERIFICATION_PREFIX_OAUTH: &str = "oauth:";
const VERIFICATION_PREFIX_ACCOUNT_LINKING: &str = "oauth:";

// -------------------- Social Sign In --------------------

#[derive(Debug, Deserialize)]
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
pub async fn sign_in_social<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<SignInSocialRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Parse request
    let body = body.into_inner();

    // ----- Get context
    let store = ctx.store();
    let config = ctx.config();

    // ----- Resolve callback URLs
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, body.callback_url.as_deref())?;
    let provider_callback_url =
        get_provider_callback_url(&request_origin, &config.base_path, &body.provider)?;

    // ----- Initialize provider
    let provider = config
        .social_providers
        .get(&body.provider)
        .ok_or_else(|| AuthrCoreError::ProviderNotFound(body.provider.clone()))?;
    let provider_id = provider.id().to_owned();
    let oauth = ctx
        .oauth2_client(&provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;

    // ----- Create OAuth transaction
    let (code_challenge, code_verifier) = generate_pkce_pair();
    let state = generate_random_token();
    let browser_binding_token = generate_random_token();
    let browser_binding_hash = ctx.secrets().hash_session_token(&browser_binding_token);
    let authorization_url = oauth
        .authorization_url_with_scopes(
            &state,
            code_challenge,
            &provider_callback_url,
            body.scopes.as_deref(),
        )
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;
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
        return Ok(HttpResponse::Ok().cookie(binding_cookie).json(json!({
            "url": authorization_url,
        })));
    }

    // ----- Redirect to provider
    Ok(HttpResponse::Found()
        .insert_header((header::LOCATION, authorization_url.to_string()))
        .cookie(binding_cookie)
        .finish())
}

// -------------------- OAuth Callback --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OAuthCallbackPath {
    provider: String,
}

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
pub async fn callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    query: extract::Query<OAuthCallbackQuery>,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    path: extract::Path<OAuthCallbackPath>,
) -> Result<HttpResponse, ServerError> {
    // ----- Get context
    let ctx = ctx.into_inner();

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
        get_provider_callback_url(&request_origin, &ctx.config().base_path, &provider_id)?;

    // ----- Identify callback flow
    let flow = identify_oauth_callback(ctx.as_ref(), state).await?;

    // ----- Extract browser-binding token
    let binding_cookie_name = oauth_binding_cookie_name(state);

    let browser_binding_token = req
        .cookie(&binding_cookie_name)
        .map(|c| c.value().to_owned());

    // ----- Execute callback
    match flow {
        OAuthCallbackFlow::SignIn => {
            handle_oauth_callback(
                ctx.as_ref(),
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
                ctx.as_ref(),
                &provider_id,
                browser_binding_token.as_deref(),
                query,
                &provider_callback_url,
            )
            .await
        }
    }
}

async fn handle_oauth_callback<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    provider_id: &str,
    browser_binding_token: Option<&str>,
    query: OAuthCallbackQuery,
    provider_callback_url: &Url,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<HttpResponse<BoxBody>, ServerError> {
    let state = query
        .state
        .as_deref()
        .ok_or(ServerError::InvalidCallbackUrl)?;

    let store = ctx.store();

    // ----- Load transaction
    let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{state}");

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    // ----- Validate transaction
    if verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::InvalidVerificationToken.into());
    }

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| AuthrCoreError::InvalidVerificationToken)?;

    if transaction.provider_id != provider_id {
        return Err(AuthrCoreError::InvalidVerificationToken.into());
    }

    // ----- Validate browser binding
    let browser_binding_token =
        browser_binding_token.ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;
    if ctx.secrets().hash_session_token(browser_binding_token) != transaction.browser_binding_hash {
        return Err(AuthrCoreError::InvalidVerificationToken.into());
    }

    // ----- Consume transaction
    let Some(consumed) = store.consume_verification(&identifier).await? else {
        return Err(AuthrCoreError::InvalidVerificationToken.into());
    };
    if consumed.expires_at <= Utc::now() {
        return Err(AuthrCoreError::InvalidVerificationToken.into());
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
    let code = query.code.ok_or(AuthrCoreError::InvalidVerificationToken)?;

    let oauth = ctx
        .oauth2_client(&provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;

    let verifier = PkceCodeVerifier::new(transaction.code_verifier);

    let tokens = match oauth
        .exchange_code(&code, verifier.secret(), &provider_callback_url)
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
    let account_cfg = &ctx.config().security.account;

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
                        .ok_or(AuthrCoreError::AccountNotFound)?;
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
        if !ctx.is_email_valid(&email) {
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
            ctx.session_lifetime(true),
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
        .json(json!({"status": true, "user": user})))
}

async fn handle_account_link_callback<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    provider_id: &str,
    browser_binding_token: Option<&str>,
    query: OAuthCallbackQuery,
    provider_callback_url: &Url,
) -> Result<HttpResponse<BoxBody>, ServerError> {
    let state = query
        .state
        .as_deref()
        .ok_or(ServerError::InvalidCallbackUrl)?;

    // ----- Validate account-link transaction
    let store = ctx.store();
    let config = ctx.config();

    // ----- Check account-linking configuration
    if !config.security.account.linking_enabled {
        return Err(AuthrCoreError::FeatureDisabled("Account linking").into());
    }

    // ----- Load account-link transaction
    let identifier = format!("{VERIFICATION_PREFIX_ACCOUNT_LINKING}{state}");

    let verification = store
        .find_verification_by_identifier(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;

    if verification.expires_at <= Utc::now() {
        return Err(AuthrCoreError::AccountLinkTransactionExpired.into());
    }

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| AuthrCoreError::InvalidAccountLinkTransaction)?;

    if transaction.provider_id != provider_id {
        return Err(AuthrCoreError::InvalidAccountLinkTransaction.into());
    }

    let link = transaction
        .link
        .as_ref()
        .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;

    let user_id = link.user_id;
    let session_id = link.session_id;

    // ----- Validate browser binding
    let browser_binding_token =
        browser_binding_token.ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;
    if ctx.secrets().hash_session_token(browser_binding_token) != transaction.browser_binding_hash {
        return Err(AuthrCoreError::InvalidAccountLinkTransaction.into());
    }

    // ----- Consume transaction
    let consumed = store
        .consume_verification(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;

    if consumed.expires_at <= Utc::now() {
        return Err(AuthrCoreError::AccountLinkTransactionExpired.into());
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
        .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;

    // ----- Validate session and load user
    validate_link_session(&ctx, user_id, session_id).await?;

    let user = store
        .find_user_by_id(&user_id.to_string())
        .await?
        .ok_or(AuthrCoreError::UserNotFound)?;

    // ----- Exchange code and retrieve provider identity
    let (provider_user, access_token, refresh_token, access_token_expires_at, scope, id_token) =
        if let Some(nonce) = transaction.nonce.as_deref() {
            let identity = ctx
                .oidc_client(&transaction.provider_id)
                .ok_or(AuthrCoreError::ProviderClientMissing)?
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
            let oauth = ctx
                .oauth2_client(&transaction.provider_id)
                .ok_or(AuthrCoreError::ProviderClientMissing)?;

            let tokens = oauth
                .exchange_code(&code, &transaction.code_verifier, &provider_callback_url)
                .await
                .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

            let provider_user = oauth
                .get_user_info(tokens.access_token().secret())
                .await
                .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;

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
        return Err(AuthrCoreError::InvalidProviderIdentity.into());
    }

    if let Some(provider_email) = provider_user.email.as_deref()
        && !config.security.account.allow_different_emails
        && !user
            .email
            .trim()
            .eq_ignore_ascii_case(provider_email.trim())
    {
        return Err(AuthrCoreError::AccountEmailMismatch.into());
    }

    // ----- Find existing account
    let existing = store
        .find_account_by_provider(&transaction.provider_id, &provider_user.id)
        .await?;

    let is_existing = existing.is_some();

    // ----- Build account record
    let mut account = match existing {
        Some(account) if account.user_id != user_id => {
            return Err(AuthrCoreError::AccountAlreadyLinked.into());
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
            .ok_or(AuthrCoreError::AccountNotFound)?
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
            .ok_or(AuthrCoreError::UserNotFound)?;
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
        .json(json!({
            "status": true,
            "accounts": {
                "id": account.id,
                "providerId": account.provider_id,
                "accountId": account.account_id,
                "userId": account.user_id,
                "scopes": account.scope.as_deref().map(crate::utils::helpers::parse_scopes),
                "createdAt": account.created_at,
                "updatedAt": account.updated_at,
            }
        })))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthCallbackFlow {
    SignIn,
    LinkAccount,
}

pub async fn identify_oauth_callback<D>(
    ctx: &AuthrContext<D>,
    state: &str,
) -> Result<OAuthCallbackFlow, AuthrCoreError>
where
    D: AuthDatabase + 'static,
{
    let identifier = format!("oauth:{state}");

    let verification = ctx
        .store()
        .find_verification_by_identifier(&identifier)
        .await?
        .ok_or(AuthrCoreError::InvalidVerificationToken)?;

    let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
        .map_err(|_| AuthrCoreError::InvalidVerificationToken)?;

    if verification.expires_at <= chrono::Utc::now() {
        return Err(AuthrCoreError::InvalidVerificationToken);
    }

    Ok(if transaction.link.is_some() {
        OAuthCallbackFlow::LinkAccount
    } else {
        OAuthCallbackFlow::SignIn
    })
}
