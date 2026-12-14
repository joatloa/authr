use std::fmt;

use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract, header};
use utoipa::ToSchema;

use authr_core::{
    AuthrConfig, AuthrPool, crypto::generate_random_token, middleware::get_request_origin,
};
use authr_oauth::{OAuthTransaction, generate_pkce_pair};

use super::VERIFICATION_PREFIX_OAUTH;
use crate::auth::{
    AuthPluginContext,
    cookies::build_oauth_binding_cookie,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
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

    /// Unvalidated application URL to redirect to after authentication.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,

    /// Return the authorization URL without redirecting.
    #[serde(default)]
    pub disable_redirect: bool,

    /// Override the provider's default OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SignInSocialResponse {
    pub url: String,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum SignInSocialError {
    InvalidRequestOrigin,
    InvalidCallbackUrl,
    ProviderNotFound,
    ProviderClientMissing,
    OAuthOperationFailed,
    TransactionSerializationFailed,
    DatabaseError,
}

impl SignInSocialError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin | Self::InvalidCallbackUrl | Self::ProviderNotFound => {
                StatusCode::BAD_REQUEST
            }
            Self::ProviderClientMissing
            | Self::TransactionSerializationFailed
            | Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::OAuthOperationFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for SignInSocialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
            Self::ProviderNotFound => "OAuth provider not found",
            Self::ProviderClientMissing => "Provider client not found",
            Self::OAuthOperationFailed => "OAuth provider operation failed",
            Self::TransactionSerializationFailed => "Failed to serialize OAuth transaction",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for SignInSocialError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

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
        (status = 400, description = "The request origin, callback URL, or OAuth provider is invalid.", body = ErrorResponse),
        (status = 500, description = "Provider client, transaction serialization, or database operation failed.", body = ErrorResponse),
        (status = 502, description = "OAuth provider authorization URL generation failed.", body = ErrorResponse)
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
pub async fn sign_in_social<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignInSocialRequest>,
) -> Result<HttpResponse, SignInSocialError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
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

    let oauth = plugin_ctx
        .oauth2_client(&provider_id)
        .ok_or(SignInSocialError::ProviderClientMissing)?;

    // ----- Create OAuth transaction
    let (code_challenge, code_verifier) = generate_pkce_pair();
    let state = generate_random_token();

    let browser_binding_token = generate_random_token();
    let browser_binding_hash = store.hash_session_token(&browser_binding_token);

    let authorization_url = oauth
        .authorization_url_with_scopes(
            &state,
            code_challenge,
            &provider_callback_url,
            body.scopes.as_deref(),
        )
        .map_err(|_| SignInSocialError::OAuthOperationFailed)?;

    let transaction = OAuthTransaction {
        provider_id: provider_id.clone(),
        code_verifier: code_verifier.secret().to_owned(),
        callback_url,
        nonce: None,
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
