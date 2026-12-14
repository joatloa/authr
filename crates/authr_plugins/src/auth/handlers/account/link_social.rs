use std::fmt;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract, header};
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrPool, crypto::generate_random_token, middleware::get_request_origin,
};
use authr_oauth::{OAuthLinkTransaction, OAuthTransaction, generate_pkce_pair};

use super::VERIFICATION_PREFIX_ACCOUNT_LINKING;
use crate::auth::{
    AuthPluginContext,
    cookies::build_oauth_binding_cookie,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    types::Verification,
    utils::{
        get_authenticated_session, get_provider_callback_url, resolve_callback_url,
        validate_link_session,
    },
};

// -------------------- Constants --------------------

pub const LINK_SOCIAL_PATH: &str = "/link-social";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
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

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LinkSocialAccountResponse {
    /// Authorization URL when redirection is disabled.
    pub url: String,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum LinkSocialAccountError {
    Unauthenticated,
    AccountLinkingDisabled,
    InvalidLinkSession,
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    ProviderNotFound,
    ProviderClientMissing,
    OAuthOperationFailed,
    DatabaseError,
}

impl LinkSocialAccountError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::AccountLinkingDisabled => StatusCode::FORBIDDEN,
            Self::InvalidLinkSession => StatusCode::UNAUTHORIZED,
            Self::InvalidRequestOrigin | Self::InvalidCallbackUrl => StatusCode::BAD_REQUEST,
            Self::ProviderNotFound => StatusCode::NOT_FOUND,
            Self::ProviderClientMissing | Self::OAuthOperationFailed | Self::DatabaseError => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

impl fmt::Display for LinkSocialAccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::AccountLinkingDisabled => "Account linking is disabled",
            Self::InvalidLinkSession => "Invalid account linking session",
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::ProviderNotFound => "OAuth provider not found",
            Self::ProviderClientMissing => "Provider client not found",
            Self::OAuthOperationFailed => "OAuth operation failed",
            Self::DatabaseError => "Failed to store OAuth transaction",
        };

        f.write_str(message)
    }
}

impl ToResponse for LinkSocialAccountError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = LINK_SOCIAL_PATH,
    operation_id = "linkSocialAccount",
    tag = "Accounts",
    description = "Initiate OAuth account linking.",
    request_body = LinkSocialAccountRequest,
    responses(
        (status = 200, description = "Authorization URL returned when redirection is disabled.", body = LinkSocialAccountResponse),
        (status = 302, description = "Redirect to the provider authorization URL."),
        (status = 400, description = "The request origin or callback URL is invalid.", body = ErrorResponse),
        (status = 401, description = "Authentication or account linking session is invalid.", body = ErrorResponse),
        (status = 403, description = "Account linking is disabled.", body = ErrorResponse),
        (status = 404, description = "The requested OAuth provider was not found.", body = ErrorResponse),
        (status = 500, description = "A provider client, OAuth operation, or database operation failed.", body = ErrorResponse)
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
pub async fn link_social<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<LinkSocialAccountRequest>,
) -> Result<HttpResponse, LinkSocialAccountError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let config = &plugin_ctx.config;

    // ----- Get authenticated user and session token
    let (user_id, session_id) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)
            .ok_or(LinkSocialAccountError::Unauthenticated)?;

        (authenticated.user.id, authenticated.session.id)
    };

    // ----- Validate Account Linking
    if !config.security.account.linking_enabled {
        return Err(LinkSocialAccountError::AccountLinkingDisabled);
    }

    validate_link_session(&store, &plugin_ctx.config, user_id, session_id)
        .await
        .map_err(|_| LinkSocialAccountError::InvalidLinkSession)?;

    // ----- Resolve Callback URLs
    let request_origin =
        get_request_origin(&req).ok_or(LinkSocialAccountError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| LinkSocialAccountError::InvalidCallbackUrl)?;

    let provider_callback_url =
        get_provider_callback_url(&request_origin, &authr_cfg.base_path, &body.provider)
            .map_err(|_| LinkSocialAccountError::InvalidCallbackUrl)?;

    // ----- Retrieve OAuth Provider
    let provider = config
        .social_providers
        .get(&body.provider)
        .ok_or(LinkSocialAccountError::ProviderNotFound)?;

    let provider_id = provider.id().to_owned();

    let oauth = plugin_ctx
        .oauth2_client(&provider_id)
        .ok_or(LinkSocialAccountError::ProviderClientMissing)?;

    // ----- Generate OAuth Transaction Parameters
    let state = generate_random_token();

    let (code_challenge, code_verifier) = generate_pkce_pair();

    let nonce = provider.oidc_config().map(|_| generate_random_token());

    let browser_binding_token = generate_random_token();
    let browser_binding_hash = store.hash_session_token(&browser_binding_token);

    // ----- Build Authorization URL
    let authorization_url = if let Some(nonce) = nonce.as_deref() {
        plugin_ctx
            .oidc_client(&provider_id)
            .ok_or(LinkSocialAccountError::ProviderClientMissing)?
            .authorization_url_with_scopes(
                &state,
                nonce,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|_| LinkSocialAccountError::OAuthOperationFailed)?
            .url
    } else {
        oauth
            .authorization_url_with_scopes(
                &state,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|_| LinkSocialAccountError::OAuthOperationFailed)?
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
        .map_err(|_| LinkSocialAccountError::OAuthOperationFailed)?;

    store
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_ACCOUNT_LINKING}{state}"),
            value,
            Utc::now() + Duration::minutes(10),
        ))
        .await
        .map_err(|_| LinkSocialAccountError::DatabaseError)?;

    tracing::info!(
        provider = %provider_id,
        "OAuth account-link flow initiated successfully"
    );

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
