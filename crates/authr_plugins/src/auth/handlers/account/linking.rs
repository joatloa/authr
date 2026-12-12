use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract, header};
use utoipa::ToSchema;

use authr_core::{
    AuthrDatabase, GlobalContext, crypto::generate_random_token, middleware::get_request_origin,
};
use authr_oauth::{OAuthLinkTransaction, OAuthTransaction, generate_pkce_pair};

use crate::auth::{
    AuthPluginContext,
    cookies::build_oauth_binding_cookie,
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    middleware::get_authenticated_session,
    types::Verification,
    utils::{get_provider_callback_url, resolve_callback_url, validate_link_session},
};

pub const VERIFICATION_PREFIX_ACCOUNT_LINKING: &str = "oauth:";

// -------------------- Link Social Account --------------------

#[derive(Debug, Deserialize, ToSchema)]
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

#[derive(Debug, Serialize, ToSchema)]
pub struct LinkSocialAccountResponse {
    /// Authorization URL when redirection is disabled.
    pub url: String,
}

#[utoipa::path(
    post,
    path = "/link-social",
    operation_id = "linkSocialAccount",
    tag = "Accounts",
    description = "Initiate OAuth account linking.",
    request_body = LinkSocialAccountRequest,
    responses(
        (status = 200, description = "Authorization URL returned when redirection is disabled.", body = LinkSocialAccountResponse),
        (status = 302, description = "Redirect to the provider authorization URL.")
    )
)]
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
pub async fn link_social_account<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<LinkSocialAccountRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let config = &plugin_ctx.config;
    let store = &global_ctx.database;

    // ----- Get authenticated user and session token
    let (user_id, session_id) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (authenticated.user.id, authenticated.session.id)
    };

    // ----- Validate Account Linking
    if !config.security.account.linking_enabled {
        return Err(ServerError::FeatureDisabled("Account linking").into());
    }

    validate_link_session(store, &plugin_ctx.config, user_id, session_id).await?;

    // ----- Resolve Callback URLs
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

    // ----- Retrieve OAuth Provider
    let provider = config
        .social_providers
        .get(&body.provider)
        .ok_or_else(|| ServerError::ProviderNotFound(body.provider.clone()))?;

    let provider_id = provider.id().to_owned();
    let oauth = plugin_ctx
        .oauth2_client(&provider_id)
        .ok_or(ServerError::ProviderClientMissing)?;

    // ----- Generate OAuth Transaction Parameters
    let state = generate_random_token();

    let (code_challenge, code_verifier) = generate_pkce_pair();

    let nonce = provider.oidc_config().map(|_| generate_random_token());

    let browser_binding_token = generate_random_token();
    let browser_binding_hash = global_ctx
        .database
        .hash_session_token(&browser_binding_token);

    // ----- Build Authorization URL
    let authorization_url = if let Some(nonce) = nonce.as_deref() {
        plugin_ctx
            .oidc_client(&provider_id)
            .ok_or(ServerError::ProviderClientMissing)?
            .authorization_url_with_scopes(
                &state,
                nonce,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?
            .url
    } else {
        oauth
            .authorization_url_with_scopes(
                &state,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?
    };

    // ----- Store OAuth Transaction
    let transaction = OAuthTransaction {
        provider_id: provider_id.clone(),
        code_verifier: code_verifier.secret().to_owned(),
        callback_url,
        nonce,
        link: Some(OAuthLinkTransaction {
            user_id,
            session_id,
        }),
        browser_binding_hash,
    };

    let value = serde_json::to_string(&transaction)
        .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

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
            .json(LinkSocialAccountResponse {
                url: authorization_url.to_string(),
            }))
    } else {
        Ok(HttpResponse::Found()
            .append_header((header::LOCATION, authorization_url.as_str()))
            .cookie(build_oauth_binding_cookie(&state, browser_binding_token))
            .finish())
    }
}

// -------------------- Unlink Account --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlinkAccountRequest {
    pub account_id: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UnlinkAccountResponse {
    pub success: bool,
}

#[utoipa::path(
    post,
    path = "/unlink-account",
    tag = "Accounts",
    description = "Unlink a social account from the authenticated user.",
    request_body = UnlinkAccountRequest,
    responses(
        (status = 200, description = "Account unlink operation completed.", body = UnlinkAccountResponse)
    )
)]
#[tracing::instrument(name = "auth.unlink_account", skip_all, err)]
pub async fn unlink_account<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<UnlinkAccountRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;
    let config = &plugin_ctx.config;

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == user_id)
        .ok_or(ServerError::AccountNotFound)?;

    // ----- Validate Account Unlinking
    let accounts = store.find_accounts_by_user_id(&user_id.to_string()).await?;

    if !config.security.account.allow_unlinking_all && accounts.len() <= 1 {
        return Err(ServerError::CannotUnlinkLastAccount.into());
    }

    // ----- Delete Account
    let success = store.delete_account_by_id(&account.id.to_string()).await?;

    if success {
        tracing::info!(user_id = %user_id, account_id = %body.account_id, "Social account unlinked successfully");
    } else {
        tracing::warn!(user_id = %user_id, account_id = %body.account_id, "Social account could not be unlinked");
    }

    // ----- Build Response
    Ok(HttpResponse::Ok().json(UnlinkAccountResponse { success }))
}
