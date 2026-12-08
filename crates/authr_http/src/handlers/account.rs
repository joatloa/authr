use actix_web::{HttpMessage, HttpRequest, HttpResponse, Responder, web};
use authr_common::types::Verification;
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};
use authr_oauth::{OAuthLinkTransaction, OAuthTransaction, generate_pkce_pair};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::{
    cookies::build_oauth_binding_cookie,
    error::ServerError,
    middleware::session::AuthenticatedSession,
    utils::{
        helpers::{
            get_provider_callback_url, needs_token_refresh, parse_scopes, refresh_account,
            resolve_callback_url, resolve_request_origin, validate_link_session,
        },
        request_origin,
    },
};

const VERIFICATION_PREFIX_ACCOUNT_LINKING: &str = "oauth:";

// -------------------- List Accounts - GET "/list-accounts" --------------------

#[tracing::instrument(name = "auth.list_accounts", skip_all, err)]
pub async fn list_accounts<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
) -> Result<impl Responder, ServerError> {
    let authenticated = get_authenticated_session(&req)?;

    let accounts = ctx
        .store()
        .find_accounts_by_user_id(&authenticated.user.id.to_string())
        .await?;
    tracing::debug!(account_count = accounts.len(), "Retrieved linked accounts");

    Ok(HttpResponse::Ok().json(json!({
        "accounts": accounts.iter().map(|account| json!({
            "id": account.id,
            "providerId": account.provider_id,
            "accountId": account.account_id,
            "userId": account.user_id,
            "scopes": account.scope.as_deref().map(parse_scopes),
            "createdAt": account.created_at,
            "updatedAt": account.updated_at,
        })).collect::<Vec<_>>()
    })))
}

// -------------------- Link Social Account - POST "/link-social" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkSocialAccountRequest {
    /// ID of the configured OAuth provider.
    pub provider: String,

    /// Application URL to redirect to after successfully linking the account.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,

    /// Return the authorization URL without redirecting.
    #[serde(default)]
    pub disable_redirect: bool,

    /// Override the provider's default OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

#[tracing::instrument(
    name = "auth.link_social_account",
    skip_all,
    fields(
        provider = %body.provider,
        disable_redirect = body.disable_redirect,
        has_callback_url = body.callback_url.is_some(),
        has_custom_scopes = body.scopes.is_some()
    ),
    err
)]
pub async fn link_social_account<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<LinkSocialAccountRequest>,
) -> Result<HttpResponse, ServerError> {
    let authenticated = get_authenticated_session(&req)?;

    // ----- Initiate account linking
    let config = ctx.config();
    let store = ctx.store();
    if !config.security.account.linking_enabled {
        return Err(AuthrCoreError::FeatureDisabled("Account linking").into());
    }
    validate_link_session(&ctx, authenticated.user.id, authenticated.session.id).await?;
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
    let state = generate_random_token();
    let (code_challenge, code_verifier) = generate_pkce_pair();
    let nonce = provider.oidc_config().map(|_| generate_random_token());
    let browser_binding_token = generate_random_token();
    let browser_binding_hash = ctx.secrets().hash_session_token(&browser_binding_token);
    let authorization_url = if let Some(nonce) = nonce.as_deref() {
        ctx.oidc_client(&provider_id)
            .ok_or(AuthrCoreError::ProviderClientMissing)?
            .authorization_url_with_scopes(
                &state,
                nonce,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?
            .url
    } else {
        oauth
            .authorization_url_with_scopes(
                &state,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?
    };
    let transaction = OAuthTransaction {
        provider_id: provider_id.clone(),
        code_verifier: code_verifier.secret().to_owned(),
        callback_url,
        nonce,
        link: Some(OAuthLinkTransaction {
            user_id: authenticated.user.id,
            session_id: authenticated.session.id,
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
    tracing::info!(provider = %provider_id, "OAuth account-link flow initiated successfully");

    // ----- Return authorization URL
    if body.disable_redirect {
        Ok(HttpResponse::Ok()
            .cookie(build_oauth_binding_cookie(&state, browser_binding_token))
            .json(serde_json::json!({
                "url": authorization_url
            })))
    } else {
        Ok(HttpResponse::Found()
            .append_header(("Location", authorization_url.as_str()))
            .cookie(build_oauth_binding_cookie(&state, browser_binding_token))
            .finish())
    }
}

// -------------------- Unlink Account - POST "/unlink-account" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlinkAccountRequest {
    pub account_id: String,
}

#[tracing::instrument(name = "auth.unlink_account", skip_all, err)]
pub async fn unlink_account<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<UnlinkAccountRequest>,
) -> Result<impl Responder, ServerError> {
    let authenticated = get_authenticated_session(&req)?;

    let store = ctx.store();
    let config = ctx.config();
    let account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;
    let accounts = store
        .find_accounts_by_user_id(&authenticated.user.id.to_string())
        .await?;
    if !config.security.account.allow_unlinking_all && accounts.len() <= 1 {
        return Err(AuthrCoreError::CannotUnlinkLastAccount.into());
    }
    let success = store.delete_account_by_id(&account.id.to_string()).await?;
    if success {
        tracing::info!(user_id = %authenticated.user.id, account_id = %body.account_id, "Social account unlinked successfully");
    } else {
        tracing::warn!(user_id = %authenticated.user.id, account_id = %body.account_id, "Social account could not be unlinked");
    }

    Ok(HttpResponse::Ok().json(json!({
        "success": success
    })))
}

// -------------------- Get Access Token - POST "/get-access-token" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountTokenRequest {
    pub account_id: String,
}

#[tracing::instrument(name = "auth.get_access_token", skip_all, err)]
pub async fn get_access_token<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<AccountTokenRequest>,
) -> Result<impl Responder, ServerError> {
    let authenticated = get_authenticated_session(&req)?;

    let store = ctx.store();
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;
    if needs_token_refresh(&account) {
        refresh_account(&ctx, &mut account, false).await?;
    }
    let access_token = account.access_token;
    let access_token_expires_at = account.access_token_expires_at;
    let id_token = account.id_token;
    let scopes = account.scope.as_deref().map(parse_scopes);

    Ok(HttpResponse::Ok().json(json!({
        "accessToken": access_token,
        "accessTokenExpiresAt": access_token_expires_at,
        "idToken": id_token,
        "scopes": scopes,
    })))
}

// -------------------- Refresh Token - POST "/refresh-token" --------------------

#[tracing::instrument(name = "auth.refresh_token", skip_all, err)]
pub async fn refresh_token<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<AccountTokenRequest>,
) -> Result<impl Responder, ServerError> {
    let authenticated = get_authenticated_session(&req)?;

    let store = ctx.store();
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;
    refresh_account(&ctx, &mut account, true).await?;
    let access_token = account
        .access_token
        .take()
        .ok_or(AuthrCoreError::InvalidProviderIdentity)?;
    tracing::info!(user_id = %authenticated.user.id, account_id = %body.account_id, "OAuth account tokens refreshed successfully");

    Ok(HttpResponse::Ok().json(json!({
        "accessToken": access_token,
        "refreshToken": account.refresh_token,
        "accessTokenExpiresAt": account.access_token_expires_at,
        "scopes": account.scope.as_deref().map(parse_scopes),
    })))
}

// -------------------- Account Info - GET "/account-info" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountInfoQuery {
    pub account_id: String,
}

#[tracing::instrument(name = "auth.account_info", skip_all, err)]
pub async fn account_info<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    query: web::Query<AccountInfoQuery>,
) -> Result<impl Responder, ServerError> {
    let authenticated = get_authenticated_session(&req)?;

    let mut account = ctx
        .store()
        .find_account_by_id(&query.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;
    if needs_token_refresh(&account) {
        refresh_account(&ctx, &mut account, false).await?;
    }
    let access_token = account
        .access_token
        .as_deref()
        .ok_or(AuthrCoreError::InvalidProviderIdentity)?;
    let oauth = ctx
        .oauth2_client(&account.provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;
    let provider_user = oauth
        .get_user_info(access_token)
        .await
        .map_err(|error| AuthrCoreError::OAuthOperationFailed(error.to_string()))?;
    tracing::debug!(user_id = %authenticated.user.id, account_id = %query.account_id, "Retrieved provider account information");

    Ok(HttpResponse::Ok().json(json!({
        "id": provider_user.id,
        "name": provider_user.name,
        "email": provider_user.email,
        "image": provider_user.image,
        "emailVerified": provider_user.email_verified,
    })))
}

// -------------------- Helpers --------------------

/// Retrieves the authenticated session attached by the session middleware.
fn get_authenticated_session(req: &HttpRequest) -> Result<AuthenticatedSession, ServerError> {
    req.extensions()
        .get::<AuthenticatedSession>()
        .cloned()
        .ok_or(ServerError::Internal)
}
