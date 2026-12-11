use std::sync::Arc;

use uniroute::{HeaderMap, HttpRequest, HttpResponse, Next, Payload, UnirouteError, header};

use authr_core::{context::AuthrContext, database::AuthDatabase};
use url::Url;

/// Validates the request's Origin or Referer against configured trusted origins.
///
/// Origin takes precedence when present. A malformed or untrusted Origin does
/// not fall back to Referer.
pub fn validate_request_origin<D: AuthDatabase + 'static>(
    headers: &HeaderMap,
    context: &AuthrContext<D>,
) -> bool {
    let origin_values = headers.get_all(header::ORIGIN).iter().collect::<Vec<_>>();

    if origin_values.len() > 1 {
        return false;
    }

    if let Some(origin) = origin_values.first() {
        let Ok(origin) = origin.to_str() else {
            return false;
        };

        if origin == "null" {
            return false;
        }

        return context.config().is_origin_allowed(origin);
    }

    let referer_values = headers.get_all(header::REFERER).iter().collect::<Vec<_>>();

    if referer_values.len() != 1 {
        return false;
    }

    let Ok(referer) = referer_values[0].to_str() else {
        return false;
    };

    let Ok(referer) = Url::parse(referer) else {
        return false;
    };

    context
        .config()
        .is_origin_allowed(&referer.origin().ascii_serialization())
}

/// Protects unsafe HTTP requests against cross-site request forgery.
///
/// Safe methods bypass origin validation. Unsafe requests are validated when
/// browser context is present, such as cookies, Fetch Metadata headers, or
/// Origin/Referer headers.
#[tracing::instrument(target = "middleware::csrf::csrf_protection", skip_all, err)]
pub async fn csrf_protection<D: AuthDatabase + 'static>(
    req: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    if !is_unsafe_method(req.method()) {
        return next.call(req, payload).await;
    }

    let headers = req.headers();

    // ----- Inspect Browser Context
    let has_cookies = headers.contains_key(header::COOKIE);

    let fetch_site = header_value(headers, "sec-fetch-site");
    let fetch_mode = header_value(headers, "sec-fetch-mode");
    let fetch_dest = header_value(headers, "sec-fetch-dest");

    let has_fetch_metadata = [fetch_site, fetch_mode, fetch_dest]
        .into_iter()
        .flatten()
        .any(|value| !value.trim().is_empty());

    let has_origin_or_referer =
        headers.contains_key(header::ORIGIN) || headers.contains_key(header::REFERER);

    // ----- Prevent Cross-Site Navigation Login CSRF
    if fetch_site.is_some_and(|value| value.eq_ignore_ascii_case("cross-site"))
        && fetch_mode.is_some_and(|value| value.eq_ignore_ascii_case("navigate"))
    {
        tracing::debug!("Rejected cross-site navigation request");

        return Ok(HttpResponse::Forbidden()
            .json(serde_json::json!({"message": "Invalid request origin"})));
    }

    // ----- Validate Request Origin
    if has_cookies || has_fetch_metadata || has_origin_or_referer {
        let Some(context) = req.app_data::<Arc<AuthrContext<D>>>() else {
            tracing::error!("AuthrContext is missing from router application data");

            return Ok(HttpResponse::InternalServerError().finish());
        };

        if !validate_request_origin(headers, context) {
            tracing::debug!("Rejected request with an invalid origin");

            return Ok(HttpResponse::Forbidden()
                .json(serde_json::json!({"message": "Invalid request origin"})));
        }
    }

    next.call(req, payload).await
}

fn header_value<'a>(headers: &'a header::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn is_unsafe_method(method: &uniroute::Method) -> bool {
    !matches!(
        *method,
        uniroute::Method::GET | uniroute::Method::HEAD | uniroute::Method::OPTIONS
    )
}
