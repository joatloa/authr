use actix_web::{HttpRequest, HttpResponse, http::header, web};
use serde::Deserialize;
use serde_json::json;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::auth::{SignOutInput, sign_out as sign_out_operation};

use crate::{
    cookies::{build_removal_session_cookie, extract_session_token},
    error::ServerError,
    utils::request_origin,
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
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SignOutRequest>,
) -> Result<HttpResponse, ServerError> {
    let body = body.into_inner();

    // ----- Execute Sign Out
    let result = sign_out_operation(
        ctx.get_ref(),
        SignOutInput {
            session_token: extract_session_token(&req),
            callback_url: body.callback_url.clone(),
            request_origin: request_origin(&req)?,
            state: body.state,
        },
    )
    .await?;

    // ----- Build response
    let mut response = HttpResponse::Ok();

    if let Some(url) = result.provider_logout_url {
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
