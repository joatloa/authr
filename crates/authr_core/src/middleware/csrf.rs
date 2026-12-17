//! Middleware for browser cross-site request forgery protection.
//!
//! [`csrf_protection`] rejects unsafe requests that carry browser context
//! (cookies, Fetch Metadata headers, or `Origin`/`Referer` headers) unless the
//! request's origin is trusted by [`AuthrConfig`]. Safe methods (`GET`,
//! `HEAD`, `OPTIONS`) and unsafe requests with no browser context pass through
//! without an origin check.
//!
//! [`validate_request_origin`] and [`OriginValidationError`] expose the origin
//! validation logic for callers that need to apply the same rules outside the
//! middleware.

use uniroute::{HeaderMap, HttpRequest, HttpResponse, Next, Payload, UnirouteError, header};
use url::Url;

use crate::config::AuthrConfig;

/// Protects unsafe HTTP requests against cross-site request forgery.
///
/// Safe methods (`GET`, `HEAD`, and `OPTIONS`) are always passed to the next
/// handler. Every other method is checked as follows:
///
/// 1. If Fetch Metadata reports `Sec-Fetch-Site: cross-site` together with
///    `Sec-Fetch-Mode: navigate` (comparisons are ASCII case-insensitive), the
///    request is rejected immediately with `403 Forbidden` and
///    `{"message":"Invalid request origin"}`. This blocks cross-site
///    navigation requests before origin validation.
/// 2. The middleware considers browser context present when the request has a
///    `Cookie` header, any non-empty trimmed `Sec-Fetch-Site`,
///    `Sec-Fetch-Mode`, or `Sec-Fetch-Dest` header, or an `Origin` or
///    `Referer` header.
/// 3. If browser context is present, `AuthrConfig` must be registered as
///    router application data. Missing configuration produces an empty
///    `500 Internal Server Error`. The request's `Origin` (preferred) or
///    `Referer` is validated with [`validate_request_origin`]; a failure
///    produces `403 Forbidden` with the same JSON message. A malformed or
///    untrusted `Origin` never falls back to `Referer`.
/// 4. If no browser context is present, the request passes through without
///    requiring `AuthrConfig`.
///
/// On success the request continues to `next`; any pipeline error from a
/// downstream handler or middleware is returned unchanged.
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

/// Reasons an `Origin`/`Referer` check can reject a request.
///
/// Returned by [`validate_request_origin`]. These variants carry diagnostic
/// detail only; callers should treat every variant as an untrusted request.
#[derive(Debug)]
pub enum OriginValidationError {
    /// More than one `Origin` header was present.
    MultipleOriginHeaders,
    /// The single `Origin` header was not valid visible ASCII text.
    InvalidOriginHeader,
    /// The `Origin` header was the literal opaque value `"null"`.
    NullOrigin,
    /// The `Origin` header parsed as an origin that is not trusted by the
    /// configuration. Contains the raw header value.
    UntrustedOrigin(String),
    /// No `Origin` header was present and there were zero or multiple
    /// `Referer` headers.
    MissingOrMultipleRefererHeaders,
    /// The single `Referer` header was not valid visible ASCII text.
    InvalidRefererHeader,
    /// The `Referer` header was not a parseable URL.
    MalformedReferer,
    /// The `Referer` header parsed successfully, but its serialized origin is
    /// not trusted by the configuration. Contains the serialized origin.
    UntrustedReferer(String),
}

/// Validates the request's Origin or Referer against configured trusted origins.
///
/// `Origin` takes precedence when present:
///
/// - At most one `Origin` header is allowed. Multiple values produce
///   [`OriginValidationError::MultipleOriginHeaders`].
/// - The value must be visible ASCII ([`OriginValidationError::InvalidOriginHeader`]
///   otherwise) and must not be `"null"`
///   ([`OriginValidationError::NullOrigin`]).
/// - The exact value is checked with [`AuthrConfig::is_origin_allowed`].
///   Failure returns [`OriginValidationError::UntrustedOrigin`].
/// - A malformed or untrusted `Origin` does not fall back to `Referer`.
///
/// If no `Origin` header is present, exactly one `Referer` header is required
/// ([`OriginValidationError::MissingOrMultipleRefererHeaders`] otherwise). It
/// must be visible ASCII and parse as a URL; its serialized origin is then
/// checked with [`AuthrConfig::is_origin_allowed`]. Failures return
/// [`OriginValidationError::InvalidRefererHeader`],
/// [`OriginValidationError::MalformedReferer`], or
/// [`OriginValidationError::UntrustedReferer`].
///
/// # Example
///
/// ```
/// use authr_core::{
///     AuthrConfig,
///     config::BaseUrl,
///     middleware::{OriginValidationError, validate_request_origin},
/// };
/// use uniroute::{HeaderMap, header::{self, HeaderValue}};
///
/// let config = AuthrConfig {
///     app_name: "Example".into(),
///     base_url: BaseUrl::from("https://api.example.com"),
///     base_path: "/api/auth".into(),
///     secret: "a-secret-of-at-least-32-bytes-long".into(),
///     trusted_origins: ["https://app.example.com"].into_iter().collect(),
/// };
///
/// let mut headers = HeaderMap::new();
/// headers.insert(header::ORIGIN, HeaderValue::from_static("https://app.example.com"));
/// assert!(validate_request_origin(&headers, &config).is_ok());
///
/// headers.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
/// assert!(matches!(
///     validate_request_origin(&headers, &config),
///     Err(OriginValidationError::UntrustedOrigin(_))
/// ));
/// ```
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

/// Returns the first value of `name` as text if present and valid UTF-8.
fn header_value<'a>(headers: &'a header::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Returns whether `method` requires origin validation.
fn is_unsafe_method(method: &uniroute::Method) -> bool {
    !matches!(
        *method,
        uniroute::Method::GET | uniroute::Method::HEAD | uniroute::Method::OPTIONS
    )
}
