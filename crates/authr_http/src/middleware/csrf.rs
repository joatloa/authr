use actix_web::{
    Error, HttpResponse,
    body::{EitherBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    error::ErrorInternalServerError,
    http::Method,
    middleware::Next,
    web,
};

use authr_core::{context::AuthrContext, database::AuthDatabase};

use crate::middleware::origin::validate_request_origin;

/// Protects unsafe HTTP requests against cross-site request forgery.
///
/// Safe methods bypass origin validation. Unsafe requests are validated when
/// browser context is present, such as cookies, Fetch Metadata headers, or
/// Origin/Referer headers.
#[tracing::instrument(target = "middleware::csrf::csrf_protection", skip_all, err)]
pub async fn csrf_protection<D, B>(
    req: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, Error>
where
    D: AuthDatabase + 'static,
    B: MessageBody + 'static,
{
    // ----- Check request method
    if !is_unsafe_method(req.method()) {
        return Ok(next.call(req).await?.map_into_left_body());
    }

    let headers = req.headers();

    // ----- Inspect browser context
    let has_cookies = headers.contains_key("cookie");

    let fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok());

    let fetch_mode = headers
        .get("sec-fetch-mode")
        .and_then(|value| value.to_str().ok());

    let fetch_dest = headers
        .get("sec-fetch-dest")
        .and_then(|value| value.to_str().ok());

    let has_fetch_metadata = [fetch_site, fetch_mode, fetch_dest]
        .into_iter()
        .flatten()
        .any(|value| !value.trim().is_empty());

    let has_origin_or_referer = headers.contains_key("origin") || headers.contains_key("referer");

    // ----- Prevent cross-site navigation login CSRF
    if fetch_site.is_some_and(|value| value.eq_ignore_ascii_case("cross-site"))
        && fetch_mode.is_some_and(|value| value.eq_ignore_ascii_case("navigate"))
    {
        tracing::debug!("Rejected cross-site navigation request");

        return forbidden(req);
    }

    // ----- Validate request origin
    let should_validate_origin = has_cookies || has_fetch_metadata || has_origin_or_referer;

    if should_validate_origin {
        let Some(ctx) = req.app_data::<web::Data<AuthrContext<D>>>() else {
            tracing::error!("AuthrContext is missing from application data");

            return Err(ErrorInternalServerError("AuthrContext is missing"));
        };

        if !validate_request_origin(&req, ctx.get_ref()) {
            tracing::debug!("Rejected request with an invalid origin");

            return forbidden(req);
        }
    }

    Ok(next.call(req).await?.map_into_left_body())
}

// -------------------- Helpers --------------------

/// Returns whether a method can modify server-side state.
fn is_unsafe_method(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Builds the response returned when a request fails CSRF validation.
fn forbidden<B>(req: ServiceRequest) -> Result<ServiceResponse<EitherBody<B>>, Error>
where
    B: MessageBody + 'static,
{
    let response = HttpResponse::Forbidden().json(serde_json::json!({
        "message": "Invalid request origin"
    }));

    Ok(req.into_response(response).map_into_right_body())
}
