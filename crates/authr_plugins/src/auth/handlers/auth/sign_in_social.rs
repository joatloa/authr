use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, extract, header};
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrStore, crypto::generate_random_token, middleware::get_request_origin,
};
use authr_oauth::{OAuthTransaction, generate_pkce_pair};

use super::VERIFICATION_PREFIX_OAUTH;
use crate::auth::{
    AuthPluginContext,
    cookies::build_oauth_binding_cookie,
    database::operations::AuthDatabaseOperations,
    handlers::{ErrorResponse, types::impl_auth_error_response},
    types::Verification,
    utils::{get_provider_callback_url, resolve_callback_url},
};

// -------------------- Constants --------------------

pub const SIGN_IN_SOCIAL_PATH: &str = "/sign-in/social";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInSocialRequest {
    /// ID of the configured OAuth provider.
    pub provider: String,

    /// Application URL to redirect to after successful authentication.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,

    /// Whether to return the authorization URL instead of redirecting.
    #[serde(default)]
    pub disable_redirect: bool,

    /// Overrides the provider's default scopes when provided.
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SignInSocialResponse {
    /// Authorization URL to redirect the user to for authentication.
    pub url: String,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize, thiserror::Error)]
pub enum SignInSocialError {
    #[error("Invalid request origin")]
    InvalidRequestOrigin,
    #[error("Invalid callback URL")]
    InvalidCallbackUrl,
    #[error("OAuth provider not found")]
    ProviderNotFound,
    #[error("Provider client not found")]
    ProviderClientMissing,
    #[error("OAuth provider operation failed")]
    OAuthOperationFailed,
    #[error("Failed to serialize OAuth transaction")]
    TransactionSerializationFailed,
    #[error("Database operation failed")]
    DatabaseError,
}

impl SignInSocialError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin | Self::InvalidCallbackUrl => StatusCode::BAD_REQUEST,
            Self::ProviderNotFound => StatusCode::NOT_FOUND,
            Self::ProviderClientMissing
            | Self::TransactionSerializationFailed
            | Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::OAuthOperationFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl_auth_error_response!(SignInSocialError);

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = SIGN_IN_SOCIAL_PATH,
    operation_id = "signInSocial",
    tag = "Authentication",
    description = "Initiate OAuth authentication with a configured social provider.",
    request_body = SignInSocialRequest,
    responses(
        (status = 200, description = "Authorization URL returned when redirection is disabled.", body = SignInSocialResponse),
        (status = 302, description = "Redirect to the provider authorization URL."),
        (status = 400, description = "The request origin or callback URL is invalid.", body = ErrorResponse),
        (status = 404, description = "The OAuth provider was not found.", body = ErrorResponse),
        (status = 500, description = "Provider client, transaction serialization, or database operation failed.", body = ErrorResponse),
        (status = 502, description = "OAuth provider authorization URL generation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(
    name = "sign_in_social",
    skip_all,
    fields(
        provider = %body.provider,
        disable_redirect = body.disable_redirect,
        has_callback_url = body.callback_url.is_some(),
        has_custom_scopes = body.scopes.is_some()
    ),
    err
)]
pub async fn sign_in_social<P>(
    req: HttpRequest,
    store: extract::Data<AuthrStore<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignInSocialRequest>,
) -> Result<HttpResponse, SignInSocialError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    // ----- Parse request
    let body = body.into_inner();

    // ----- Get context
    let config = &plugin_ctx.config;

    // ----- Resolve callback URLs
    let request_origin = get_request_origin(&req).ok_or(SignInSocialError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| SignInSocialError::InvalidCallbackUrl)?;

    let provider_callback_url =
        get_provider_callback_url(&request_origin, &authr_cfg.base_path, &body.provider)
            .map_err(|_| SignInSocialError::InvalidCallbackUrl)?;

    // ----- Initialize provider
    let provider = config
        .social_providers
        .get(&body.provider)
        .ok_or(SignInSocialError::ProviderNotFound)?;

    let provider_id = provider.id().to_owned();

    // ----- Create OAuth transaction
    let (code_challenge, code_verifier) = generate_pkce_pair();
    let state = generate_random_token();

    let browser_binding_token = generate_random_token();
    let browser_binding_hash = store
        .hash_session_token(&browser_binding_token)
        .map_err(|_| SignInSocialError::DatabaseError)?;

    // ----- Build authorization URL
    let (authorization_url, nonce) = if provider.oidc_config().is_some() {
        let nonce = generate_random_token();

        let oidc = plugin_ctx
            .oidc_client(&provider_id)
            .ok_or(SignInSocialError::ProviderClientMissing)?;

        let authorization = oidc
            .authorization_url_with_scopes(
                &state,
                &nonce,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|_| SignInSocialError::OAuthOperationFailed)?;

        (authorization.url, Some(authorization.nonce))
    } else {
        let oauth = plugin_ctx
            .oauth2_client(&provider_id)
            .ok_or(SignInSocialError::ProviderClientMissing)?;

        let authorization_url = oauth
            .authorization_url_with_scopes(
                &state,
                code_challenge,
                &provider_callback_url,
                body.scopes.as_deref(),
            )
            .map_err(|_| SignInSocialError::OAuthOperationFailed)?;

        (authorization_url, None)
    };

    let transaction = OAuthTransaction {
        provider_id: provider_id.clone(),
        code_verifier: code_verifier.secret().to_owned(),
        callback_url,
        nonce,
        link: None,
        browser_binding_hash,
    };

    let transaction_value = serde_json::to_string(&transaction)
        .map_err(|_| SignInSocialError::TransactionSerializationFailed)?;

    // ----- Store transaction
    store
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_OAUTH}{state}"),
            transaction_value,
            chrono::Utc::now() + chrono::Duration::minutes(10),
        ))
        .await
        .map_err(|_| SignInSocialError::DatabaseError)?;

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
