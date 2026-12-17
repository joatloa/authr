//! Middleware for resolving the public origin of the current request.
//!
//! [`request_origin`] derives an origin from the request's host and scheme and
//! the configured [`BaseUrl`](crate::config::BaseUrl), stores it in request
//! extensions as [`RequestOrigin`], and lets the request continue. Handlers
//! and middleware can read it back with [`get_request_origin`], which avoids
//! repeating host/scheme parsing and base-URL fallback logic.

use uniroute::{HttpRequest, HttpResponse, Next, Payload, UnirouteError};

use crate::AuthrConfig;

/// The resolved origin of the current request.
///
/// The contained string is the ASCII-serialized origin of the resolved URL
/// (`scheme://host[:port]`), not the full URL. It is inserted into request
/// extensions by [`request_origin`] and can be retrieved by downstream
/// handlers or middleware with [`get_request_origin`].
#[derive(Debug, Clone)]
pub struct RequestOrigin(
    /// ASCII-serialized `scheme://host[:port]` origin.
    pub String,
);

/// Resolves the request origin and attaches it to the request.
///
/// The middleware reads [`AuthrConfig`] from router application data. If the
/// configuration is missing, it logs an error and returns an empty
/// `500 Internal Server Error` response. Otherwise it resolves host and scheme
/// through [`BaseUrl::resolve`](crate::config::BaseUrl::resolve) using the
/// request's host and scheme:
///
/// - a fixed `BaseUrl::Link` always resolves to its configured URL;
/// - a `BaseUrl::List` resolves to the request origin only when it matches an
///   allowed host, and otherwise falls back to the configured fallback URL.
///
/// When resolution succeeds, the resulting origin is serialized and inserted
/// into request extensions as [`RequestOrigin`] before calling `next`. If
/// resolution fails, no extension is attached and the request still continues.
/// Errors returned by downstream middleware or handlers propagate unchanged.
#[tracing::instrument(target = "middleware::origin::request_origin", skip_all, err)]
pub async fn request_origin(
    req: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    // ----- Retrieve Authr Context
    let Some(authr_cfg) = req.app_data::<AuthrConfig>() else {
        tracing::error!("AuthrContext is missing from router application data");

        return Ok(HttpResponse::InternalServerError().finish());
    };

    // ----- Resolve Request Origin
    if let Some(origin) = resolve_request_origin(&req, &authr_cfg) {
        req.extensions_mut().insert(origin);
    }

    next.call(req, payload).await
}

/// Resolves the request origin using the configured base URL.
///
/// `BaseUrl::Link` always returns its canonical URL.
/// `BaseUrl::List` uses the request host and scheme only when allowed,
/// otherwise falling back to its configured canonical URL.
fn resolve_request_origin(req: &HttpRequest, authr_cfg: &AuthrConfig) -> Option<RequestOrigin> {
    // ----- Retrieve Request Host
    let host = req.host();

    // ----- Retrieve Request Scheme
    let scheme = req.scheme();

    // ----- Resolve Base URL
    let url = authr_cfg.base_url.resolve(host, scheme).ok()?;

    Some(RequestOrigin(url.origin().ascii_serialization()))
}

/// Retrieves the origin resolved by the origin middleware.
///
/// Returns the ASCII-serialized origin inserted by [`request_origin`], or
/// `None` if the middleware did not attach an extension (for example, because
/// it was not executed for this request or the configured base URL could not
/// be resolved).
pub fn get_request_origin(req: &HttpRequest) -> Option<String> {
    req.extension::<RequestOrigin>().map(|origin| origin.0)
}
