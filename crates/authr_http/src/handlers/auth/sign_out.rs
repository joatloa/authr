use actix_web::{HttpRequest, HttpResponse, http::header, web};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::auth::{SignOutInput, sign_out as sign_out_operation};

use crate::{
    cookies::{build_removal_session_cookie, extract_session_token},
    error::ServerError,
};

// -------------------- Sign Out --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignOutRequest {
    /// The URL to redirect to after provider logout.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,

    /// Return the provider logout URL without redirecting.
    #[serde(default)]
    disable_redirect: bool,

    /// State to pass to the provider logout endpoint.
    state: Option<String>,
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
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SignOutRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Validate Post-Logout Redirect URI
    let post_logout_redirect_uri = match body.callback_url.as_deref() {
        Some(callback_url) => {
            if !ctx.config().base_url.is_allowed(callback_url) {
                return Err(ServerError::InvalidCallbackUrl);
            }

            Some(Url::parse(callback_url).map_err(|_| ServerError::InvalidCallbackUrl)?)
        }
        None => None,
    };

    // ----- Execute Sign Out
    let result = sign_out_operation(
        &ctx,
        SignOutInput {
            session_token: extract_session_token(&req),
            post_logout_redirect_uri,
            state: body.state.clone(),
        },
    )
    .await;

    // ----- Return Provider Logout URL
    if body.disable_redirect {
        return Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!({
                "url": result.provider_logout_url,
            })));
    }

    // ----- Redirect to Provider or Application
    let redirect_url = result.provider_logout_url.or_else(|| {
        body.callback_url
            .as_deref()
            .and_then(|url| Url::parse(url).ok())
    });

    if let Some(url) = redirect_url {
        return Ok(HttpResponse::Found()
            .append_header((header::LOCATION, url.to_string()))
            .cookie(build_removal_session_cookie())
            .finish());
    }

    // ----- Complete Sign Out
    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(json!({
            "success": true,
        })))
}
