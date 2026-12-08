use actix_web::{HttpRequest, HttpResponse, http::header, web};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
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
    utils::{
        OAuthCallbackFlow,
        helpers::{
            get_provider_callback_url, resolve_callback_url, resolve_request_origin,
            serialize_scopes, update_account_tokens, validate_link_session,
        },
        identify_oauth_callback, request_metadata, request_origin,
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
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SignInSocialRequest>,
) -> Result<HttpResponse, ServerError> {
    let body = body.into_inner();

    // ----- Initiate Social Sign In
    let store = ctx.store();
    let config = ctx.config();
    let request_origin = resolve_request_origin(&ctx, &request_origin(&req)?)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, body.callback_url.as_deref())?;
    let provider_callback_url =
        get_provider_callback_url(&request_origin, &config.base_path, &body.provider)?;
    let provider = config
        .social_providers
        .get(&body.provider)
        .ok_or_else(|| AuthrCoreError::ProviderNotFound(body.provider.clone()))?;
    let provider_id = provider.id().to_owned();
    let oauth = ctx
        .oauth2_client(&provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;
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
    store
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_OAUTH}{state}"),
            transaction_value,
            Utc::now() + Duration::minutes(10),
        ))
        .await?;
    tracing::info!(provider = %provider_id, "OAuth sign-in initiated successfully");
    let binding_cookie = build_oauth_binding_cookie(&state, browser_binding_token);

    // ----- Return Authorization URL
    if body.disable_redirect {
        return Ok(HttpResponse::Ok().cookie(binding_cookie).json(json!({
            "url": authorization_url,
        })));
    }

    // ----- Redirect to Provider
    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, authorization_url.to_string()))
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

#[tracing::instrument(
    name = "auth.oauth_callback",
    skip_all,
    fields(
        provider = %path.as_str(),
        has_code = query.code.is_some(),
        has_state = query.state.is_some()
    ),
    err
)]
pub async fn callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    query: web::Query<OAuthCallbackQuery>,
    ctx: web::Data<AuthrContext<D>>,
    path: web::Path<String>,
) -> Result<HttpResponse, ServerError> {
    // ----- Extract Callback Parameters
    let provider_id = path.into_inner();
    let query = query.into_inner();

    let state = query
        .state
        .as_deref()
        .ok_or(ServerError::InvalidCallbackUrl)?;

    // ----- Extract Request Metadata
    let request_origin = request_origin(&req)?;
    let (ip_address, user_agent) = request_metadata(&req);
    let resolved_origin = resolve_request_origin(&ctx, &request_origin)?;
    let provider_callback_url =
        get_provider_callback_url(&resolved_origin, &ctx.config().base_path, &provider_id)?;

    // ----- Identify Callback Flow
    let flow = identify_oauth_callback(ctx.get_ref(), state).await?;

    // ----- Extract Browser-Binding Token
    let binding_cookie_name = oauth_binding_cookie_name(state);

    let browser_binding_token = req
        .cookie(&binding_cookie_name)
        .map(|cookie| cookie.value().to_owned());

    // ----- Execute Callback
    match flow {
        OAuthCallbackFlow::SignIn => {
            let store = ctx.store();
            let identifier = format!("{VERIFICATION_PREFIX_OAUTH}{state}");
            let verification = store
                .find_verification_by_identifier(&identifier)
                .await?
                .ok_or(AuthrCoreError::InvalidVerificationToken)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthrCoreError::InvalidVerificationToken.into());
            }
            let transaction: OAuthTransaction = serde_json::from_str(&verification.value)
                .map_err(|_| AuthrCoreError::InvalidVerificationToken)?;
            if transaction.provider_id != provider_id {
                return Err(AuthrCoreError::InvalidVerificationToken.into());
            }
            let Some(binding_token) = browser_binding_token.as_deref() else {
                return Err(AuthrCoreError::InvalidVerificationToken.into());
            };
            if ctx.secrets().hash_session_token(binding_token) != transaction.browser_binding_hash {
                return Err(AuthrCoreError::InvalidVerificationToken.into());
            }
            let Some(consumed) = store.consume_verification(&identifier).await? else {
                return Err(AuthrCoreError::InvalidVerificationToken.into());
            };
            if consumed.expires_at <= Utc::now() {
                return Err(AuthrCoreError::InvalidVerificationToken.into());
            }

            if let Some(error) = query.error {
                return Ok(HttpResponse::BadRequest()
                    .cookie(build_removal_oauth_binding_cookie(state))
                    .json(json!({
                        "error": error,
                        "errorDescription": query.error_description,
                    })));
            }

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
            let provider_user = match oauth.get_user_info(tokens.access_token().secret()).await {
                Ok(user) => user,
                Err(error) => {
                    tracing::error!(error = %error, "Failed to retrieve provider user");
                    return Ok(HttpResponse::BadRequest()
                        .cookie(build_removal_oauth_binding_cookie(state))
                        .json(json!({"error": "user_info_failed"})));
                }
            };

            let account_cfg = &ctx.config().security.account;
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
                                    + Duration::seconds(
                                        duration.as_secs().min(i64::MAX as u64) as i64
                                    )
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
                match store.find_user_by_email(&email).await? {
                    Some(user) => {
                        let can_link = !account_cfg.disable_implicit_linking
                            && account_cfg.trusted_providers.contains(&provider_id)
                            && (!account_cfg.require_local_email_verified || user.email_verified);
                        if !can_link {
                            Err("account_linking_required".to_owned())
                        } else {
                            store
                                .create_account(Account::new_social(
                                    user.id,
                                    provider_id.clone(),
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
                                provider_id.clone(),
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
            let user = match user_result {
                Ok(user) => user,
                Err(error) => {
                    return Ok(HttpResponse::BadRequest()
                        .cookie(build_removal_oauth_binding_cookie(state))
                        .json(json!({"error": error})));
                }
            };
            let session = store
                .create_session(
                    Session::new(user.id, ip_address, user_agent),
                    ctx.session_lifetime(true),
                )
                .await?;
            tracing::info!(user_id = %user.id, session_id = %session.id, "User signed in successfully through OAuth");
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
        OAuthCallbackFlow::LinkAccount => {
            let store = ctx.store();
            let config = ctx.config();
            if !config.security.account.linking_enabled {
                return Err(AuthrCoreError::FeatureDisabled("Account linking").into());
            }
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
            let binding_token = browser_binding_token
                .as_deref()
                .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;
            if ctx.secrets().hash_session_token(binding_token) != transaction.browser_binding_hash {
                return Err(AuthrCoreError::InvalidAccountLinkTransaction.into());
            }
            let consumed = store
                .consume_verification(&identifier)
                .await?
                .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;
            if consumed.expires_at <= Utc::now() {
                return Err(AuthrCoreError::AccountLinkTransactionExpired.into());
            }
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
                        .append_header((header::LOCATION, url.to_string()))
                        .finish());
                }
                return Ok(HttpResponse::BadRequest()
                    .cookie(build_removal_oauth_binding_cookie(state))
                    .json(json!({"error": error, "errorDescription": query.error_description})));
            }
            let code = query
                .code
                .ok_or(AuthrCoreError::InvalidAccountLinkTransaction)?;
            validate_link_session(&ctx, user_id, session_id).await?;
            let user = store
                .find_user_by_id(&user_id.to_string())
                .await?
                .ok_or(AuthrCoreError::UserNotFound)?;
            let (
                provider_user,
                access_token,
                refresh_token,
                access_token_expires_at,
                scope,
                id_token,
            ) = if let Some(nonce) = transaction.nonce.as_deref() {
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
                let expires_at = identity.expires_in.map(|seconds| {
                    Utc::now() + Duration::seconds(seconds.min(i64::MAX as u64) as i64)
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
            let existing = store
                .find_account_by_provider(&transaction.provider_id, &provider_user.id)
                .await?;
            let is_existing = existing.is_some();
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
            update_account_tokens(
                &mut account,
                access_token,
                refresh_token,
                access_token_expires_at,
                None,
                scope,
                id_token,
            );
            let account = if is_existing {
                store
                    .update_account(account)
                    .await?
                    .ok_or(AuthrCoreError::AccountNotFound)?
            } else {
                store.create_account(account).await?
            };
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
            tracing::info!(provider = %provider_id, user_id = %user_id, account_id = %account.id, updated = is_existing, "OAuth account linked successfully");
            if let Some(callback_url) = transaction.callback_url {
                return Ok(HttpResponse::Found()
                    .append_header((header::LOCATION, callback_url))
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
    }
}
