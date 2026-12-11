use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract, header};

use authr_common::types::Verification;
use authr_core::{
    context::AuthrContext, crypto::generate_random_token, database::AuthDatabase,
    error::AuthrCoreError,
};
use authr_oauth::{OAuthLinkTransaction, OAuthTransaction, generate_pkce_pair};

use crate::{
    cookies::build_oauth_binding_cookie,
    error::ServerError,
    middleware::{origin::get_request_origin, session::AuthenticatedSession},
    utils::{
        helpers::{
            get_provider_callback_url, needs_token_refresh, parse_scopes, refresh_account,
            validate_link_session,
        },
        resolve_callback_url,
    },
};

const VERIFICATION_PREFIX_ACCOUNT_LINKING: &str = "oauth:";

// -------------------- List Accounts - GET "/list-accounts" --------------------

#[tracing::instrument(name = "auth.list_accounts", skip_all, err)]
pub async fn list_accounts<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Retrieve Linked Accounts
    let accounts = ctx
        .store()
        .find_accounts_by_user_id(&authenticated.user.id.to_string())
        .await?;

    tracing::debug!(account_count = accounts.len(), "Retrieved linked accounts");

    // ----- Build Response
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
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<LinkSocialAccountRequest>,
) -> Result<HttpResponse, ServerError> {
    let config = ctx.config();
    let store = ctx.store();

    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Validate Account Linking
    if !config.security.account.linking_enabled {
        return Err(AuthrCoreError::FeatureDisabled("Account linking").into());
    }

    validate_link_session(&ctx, authenticated.user.id, authenticated.session.id).await?;

    // ----- Resolve Callback URLs
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, body.callback_url.as_deref())?;

    let provider_callback_url =
        get_provider_callback_url(&request_origin, &config.base_path, &body.provider)?;

    // ----- Retrieve OAuth Provider
    let provider = config
        .social_providers
        .get(&body.provider)
        .ok_or_else(|| AuthrCoreError::ProviderNotFound(body.provider.clone()))?;

    let provider_id = provider.id().to_owned();
    let oauth = ctx
        .oauth2_client(&provider_id)
        .ok_or(AuthrCoreError::ProviderClientMissing)?;

    // ----- Generate OAuth Transaction Parameters
    let state = generate_random_token();

    let (code_challenge, code_verifier) = generate_pkce_pair();

    let nonce = provider.oidc_config().map(|_| generate_random_token());

    let browser_binding_token = generate_random_token();
    let browser_binding_hash = ctx.secrets().hash_session_token(&browser_binding_token);

    // ----- Build Authorization URL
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

    // ----- Store OAuth Transaction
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

    // ----- Return Authorization URL
    if body.disable_redirect {
        Ok(HttpResponse::Ok()
            .cookie(build_oauth_binding_cookie(&state, browser_binding_token))
            .json(serde_json::json!({
                "url": authorization_url
            })))
    } else {
        Ok(HttpResponse::Found()
            .append_header((header::LOCATION, authorization_url.as_str()))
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
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<UnlinkAccountRequest>,
) -> Result<HttpResponse, ServerError> {
    let store = ctx.store();
    let config = ctx.config();

    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Retrieve Account
    let account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Validate Account Unlinking
    let accounts = store
        .find_accounts_by_user_id(&authenticated.user.id.to_string())
        .await?;

    if !config.security.account.allow_unlinking_all && accounts.len() <= 1 {
        return Err(AuthrCoreError::CannotUnlinkLastAccount.into());
    }

    // ----- Delete Account
    let success = store.delete_account_by_id(&account.id.to_string()).await?;

    if success {
        tracing::info!(user_id = %authenticated.user.id, account_id = %body.account_id, "Social account unlinked successfully");
    } else {
        tracing::warn!(user_id = %authenticated.user.id, account_id = %body.account_id, "Social account could not be unlinked");
    }

    // ----- Build Response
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
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<AccountTokenRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Retrieve Account
    let store = ctx.store();
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Refresh Access Token if Needed
    if needs_token_refresh(&account) {
        refresh_account(&ctx, &mut account, false).await?;
    }

    // ----- Build Response
    Ok(HttpResponse::Ok().json(json!({
        "accessToken": account.access_token,
        "accessTokenExpiresAt": account.access_token_expires_at,
        "idToken": account.id_token,
        "scopes": account.scope.as_deref().map(parse_scopes),
    })))
}

// -------------------- Refresh Token - POST "/refresh-token" --------------------

#[tracing::instrument(name = "auth.refresh_token", skip_all, err)]
pub async fn refresh_token<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<AccountTokenRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Retrieve Account
    let store = ctx.store();
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Refresh Account Tokens
    refresh_account(&ctx, &mut account, true).await?;

    let access_token = account
        .access_token
        .take()
        .ok_or(AuthrCoreError::InvalidProviderIdentity)?;

    tracing::info!(user_id = %authenticated.user.id, account_id = %body.account_id, "OAuth account tokens refreshed successfully");

    // ----- Build Response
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
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    query: extract::Query<AccountInfoQuery>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Retrieve Account
    let mut account = ctx
        .store()
        .find_account_by_id(&query.account_id)
        .await?
        .filter(|account| account.user_id == authenticated.user.id)
        .ok_or(AuthrCoreError::AccountNotFound)?;

    // ----- Refresh Access Token if Needed
    if needs_token_refresh(&account) {
        refresh_account(&ctx, &mut account, false).await?;
    }

    // ----- Retrieve Provider User Information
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

    // ----- Build Response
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
