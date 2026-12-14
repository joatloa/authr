use std::fmt;

use authr_core::{AuthrConfig, AuthrPool, middleware::get_request_origin};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract, header};
use url::Url;
use utoipa::ToSchema;

use crate::auth::{
    AuthPluginContext,
    cookies::{build_removal_session_cookie, extract_session_token},
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    utils::{create_provider_logout_url, resolve_callback_url},
};

// -------------------- Constants --------------------

pub const SIGN_OUT_PATH: &str = "/sign-out";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignOutRequest {
    /// Unvalidated URL to redirect to after provider logout.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,

    /// Return the provider logout URL without redirecting.
    #[serde(default)]
    pub disable_redirect: bool,

    /// State to pass to the provider logout endpoint.
    pub state: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SignOutResponse {
    pub success: bool,
    pub url: Option<String>,
    pub redirect: Option<bool>,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum SignOutError {
    InvalidRequestOrigin,
    InvalidCallbackUrl,
}

impl SignOutError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequestOrigin | Self::InvalidCallbackUrl => StatusCode::BAD_REQUEST,
        }
    }
}

impl fmt::Display for SignOutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidRequestOrigin => "Invalid request origin",
            Self::InvalidCallbackUrl => "Invalid callback URL",
        };

        f.write_str(message)
    }
}

impl ToResponse for SignOutError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = SIGN_OUT_PATH,
    operation_id = "signOut",
    tag = "Authentication",
    description = "Sign out the current user and optionally initiate provider logout.",
    request_body = SignOutRequest,
    responses(
        (status = 200, description = "Session successfully terminated.", body = SignOutResponse),
        (status = 400, description = "The request origin or callback URL is invalid.", body = ErrorResponse)
    )
)]
#[tracing::instrument(
    name = "auth.sign_out",
    skip_all,
    fields(
        disable_redirect = body.disable_redirect,
        has_callback_url = body.callback_url.is_some(),
        has_state = body.state.is_some()
    ),
    err
)]
pub async fn sign_out<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    authr_cfg: extract::Data<AuthrConfig>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<SignOutRequest>,
) -> Result<HttpResponse, SignOutError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let body = body.into_inner();

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(SignOutError::InvalidRequestOrigin)?;

    let callback_url =
        resolve_callback_url(&authr_cfg, &request_origin, body.callback_url.as_deref())
            .map_err(|_| SignOutError::InvalidCallbackUrl)?
            .map(|url| Url::parse(&url))
            .transpose()
            .map_err(|_| SignOutError::InvalidCallbackUrl)?;

    // ----- Consume session
    let session = if let Some(token) = extract_session_token(&req).as_deref() {
        match store.consume_session_by_token(token).await {
            Ok(Some(session)) => {
                tracing::info!(
                    session_id = %session.id,
                    user_id = %session.user_id,
                    "Session consumed successfully"
                );
                Some(session)
            }
            Ok(None) => {
                tracing::debug!("No matching session found");
                None
            }
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "Failed to consume session during sign-out"
                );
                None
            }
        }
    } else {
        tracing::debug!("Sign-out requested without a session token");
        None
    };

    // ----- Create provider logout URL
    let provider_logout_url = if let Some(session) = session {
        tracing::debug!(user_id = %session.user_id, "Attempting provider logout");

        create_provider_logout_url(
            &store,
            &plugin_ctx,
            session.user_id,
            callback_url.as_ref(),
            body.state.as_deref(),
        )
        .await
    } else {
        tracing::debug!("Skipping provider logout: no active session");
        None
    };

    // ----- Build response
    let mut response = HttpResponse::Ok();

    if let Some(url) = provider_logout_url {
        let should_redirect = !body.disable_redirect;

        if should_redirect {
            response.append_header((header::LOCATION, url.to_string()));
        }

        return Ok(response
            .cookie(build_removal_session_cookie())
            .json(SignOutResponse {
                success: true,
                url: Some(url.to_string()),
                redirect: Some(should_redirect),
            }));
    }

    Ok(response
        .cookie(build_removal_session_cookie())
        .json(SignOutResponse {
            success: true,
            url: None,
            redirect: None,
        }))
}
