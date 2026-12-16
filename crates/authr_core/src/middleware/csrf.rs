use uniroute::{HeaderMap, HttpRequest, HttpResponse, Next, Payload, UnirouteError, header};
use url::Url;

use crate::config::AuthrConfig;

/// Protects unsafe HTTP requests against cross-site request forgery.
///
/// Safe methods bypass origin validation. Unsafe requests are validated when
/// browser context is present, such as cookies, Fetch Metadata headers, or
/// Origin/Referer headers.
#[tracing::instrument(target = "middleware::csrf::csrf_protection", skip_all, err)]
pub async fn csrf_protection(
    req: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    // ----- Skip Safe Methods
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
        let Some(authr_cfg) = req.app_data::<AuthrConfig>() else {
            tracing::error!("AuthrContext is missing from router application data");

            return Ok(HttpResponse::InternalServerError().finish());
        };

        if let Err(reason) = validate_request_origin(headers, authr_cfg) {
            tracing::debug!(
                ?reason,
                method = %req.method(),
                path = %req.uri().path(),
                "Rejected request with an invalid origin"
            );

            return Ok(HttpResponse::Forbidden()
                .json(serde_json::json!({"message": "Invalid request origin"})));
        }
    }

    next.call(req, payload).await
}

// -------------------- Origin Validation --------------------

#[derive(Debug)]
pub enum OriginValidationError {
    MultipleOriginHeaders,
    InvalidOriginHeader,
    NullOrigin,
    UntrustedOrigin(String),
    MissingOrMultipleRefererHeaders,
    InvalidRefererHeader,
    MalformedReferer,
    UntrustedReferer(String),
}

/// Validates the request's Origin or Referer against configured trusted origins.
///
/// Origin takes precedence when present. A malformed or untrusted Origin does
/// not fall back to Referer.
pub fn validate_request_origin(
    headers: &HeaderMap,
    authr_cfg: &AuthrConfig,
) -> Result<(), OriginValidationError> {
    // ----- Validate Origin Header
    let origin_values = headers.get_all(header::ORIGIN).iter().collect::<Vec<_>>();

    if origin_values.len() > 1 {
        return Err(OriginValidationError::MultipleOriginHeaders);
    }

    if let Some(origin) = origin_values.first() {
        let origin = origin
            .to_str()
            .map_err(|_| OriginValidationError::InvalidOriginHeader)?;

        if origin == "null" {
            return Err(OriginValidationError::NullOrigin);
        }

        return if authr_cfg.is_origin_allowed(origin) {
            Ok(())
        } else {
            Err(OriginValidationError::UntrustedOrigin(origin.to_owned()))
        };
    }

    // ----- Validate Referer Header
    let referer_values = headers.get_all(header::REFERER).iter().collect::<Vec<_>>();

    if referer_values.len() != 1 {
        return Err(OriginValidationError::MissingOrMultipleRefererHeaders);
    }

    let referer = referer_values[0]
        .to_str()
        .map_err(|_| OriginValidationError::InvalidRefererHeader)?;

    let referer = Url::parse(referer).map_err(|_| OriginValidationError::MalformedReferer)?;

    let origin = referer.origin().ascii_serialization();

    if authr_cfg.is_origin_allowed(&origin) {
        Ok(())
    } else {
        Err(OriginValidationError::UntrustedReferer(origin))
    }
}

// -------------------- Helpers --------------------

fn header_value<'a>(headers: &'a header::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn is_unsafe_method(method: &uniroute::Method) -> bool {
    !matches!(
        *method,
        uniroute::Method::GET | uniroute::Method::HEAD | uniroute::Method::OPTIONS
    )
}
