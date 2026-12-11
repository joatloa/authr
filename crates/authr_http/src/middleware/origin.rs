use std::sync::Arc;

use uniroute::{HttpRequest, HttpResponse, Next, Payload, UnirouteError};

use authr_core::{context::AuthrContext, database::AuthDatabase};

/// The resolved origin of the current request.
///
/// This value is attached to request extensions by the origin middleware
/// and can be retrieved by downstream handlers.
#[derive(Debug, Clone)]
pub struct RequestOrigin(pub String);

/// Resolves the request origin and attaches it to the request.
///
/// The resolved origin is shared with downstream middleware and handlers
/// through request extensions.
#[tracing::instrument(target = "middleware::origin::request_origin", skip_all, err)]
pub async fn request_origin<D: AuthDatabase + 'static>(
    req: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    // ----- Retrieve Authr Context
    let Some(context) = req.app_data::<Arc<AuthrContext<D>>>() else {
        tracing::error!("AuthrContext is missing from router application data");

        return Ok(HttpResponse::InternalServerError().finish());
    };

    // ----- Resolve Request Origin
    if let Some(origin) = resolve_request_origin(&req, context) {
        req.extensions_mut().insert(origin);
    }

    next.call(req, payload).await
}

/// Resolves the request origin using the configured base URL.
///
/// `BaseUrl::Link` always returns its canonical URL.
/// `BaseUrl::List` uses the request host and scheme only when allowed,
/// otherwise falling back to its configured canonical URL.
fn resolve_request_origin<D: AuthDatabase>(
    req: &HttpRequest,
    context: &AuthrContext<D>,
) -> Option<RequestOrigin> {
    // ----- Retrieve Request Host
    let host = req.host();

    // ----- Retrieve Request Scheme
    let scheme = req.scheme();

    // ----- Resolve Base URL
    let url = context.config().base_url.resolve(host, scheme).ok()?;

    Some(RequestOrigin(url.origin().ascii_serialization()))
}

/// Retrieves the origin resolved by the origin middleware.
pub fn get_request_origin(req: &HttpRequest) -> Option<String> {
    req.extension::<RequestOrigin>().map(|origin| origin.0)
}
