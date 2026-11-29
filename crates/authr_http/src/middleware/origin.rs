use actix_web::{dev::ServiceRequest, http::header};

use authr_core::{context::AuthrContext, database::AuthDatabase};

/// Validates the request's Origin or Referer against configured trusted origins.
///
/// Origin takes precedence when present. A malformed or untrusted Origin does
/// not fall back to Referer.
pub fn validate_request_origin<D: AuthDatabase + 'static>(
    req: &ServiceRequest,
    ctx: &AuthrContext<D>,
) -> bool {
    let headers = req.headers();

    let origin_values = headers.get_all(header::ORIGIN).collect::<Vec<_>>();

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

        return ctx.config().base_url.is_origin_allowed(origin);
    }

    let referer_values = headers.get_all(header::REFERER).collect::<Vec<_>>();

    if referer_values.len() != 1 {
        return false;
    }

    let Ok(referer) = referer_values[0].to_str() else {
        return false;
    };

    ctx.config().base_url.is_allowed(referer)
}
