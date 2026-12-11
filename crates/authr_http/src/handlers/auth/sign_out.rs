use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;
use uniroute::{HttpRequest, HttpResponse, extract, header};
use url::Url;

use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};

use crate::{
    cookies::{build_removal_session_cookie, extract_session_token},
    error::ServerError,
    middleware::origin::get_request_origin,
    utils::{helpers::create_provider_logout_url, resolve_callback_url},
};

// -------------------- Sign Out --------------------

#[derive(Debug, Deserialize)]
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
pub async fn sign_out<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: extract::Data<Arc<AuthrContext<D>>>,
    body: extract::Json<SignOutRequest>,
) -> Result<HttpResponse, ServerError> {
    let body = body.into_inner();

    // ----- Resolve callback URL
    let request_origin = get_request_origin(&req).ok_or(ServerError::InvalidRequestOrigin)?;
    let callback_url = resolve_callback_url(&ctx, &request_origin, body.callback_url.as_deref())?
        .map(|url| Url::parse(&url))
        .transpose()
        .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    // ----- Consume session
    let session = if let Some(token) = extract_session_token(&req).as_deref() {
        match ctx.store().consume_session_by_token(token).await {
            Ok(Some(session)) => {
                tracing::info!(session_id = %session.id, user_id = %session.user_id, "Session consumed successfully");
                Some(session)
            }
            Ok(None) => {
                tracing::debug!("No matching session found");
                None
            }
            Err(error) => {
                tracing::error!(error = %error, "Failed to consume session during sign-out");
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
            &ctx,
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

        return Ok(response.cookie(build_removal_session_cookie()).json(json!({
            "success": true,
            "url": url,
            "redirect": should_redirect,
        })));
    }

    Ok(response.cookie(build_removal_session_cookie()).json(json!({
        "success": true,
    })))
}
