use actix_web::{HttpRequest, http::header::USER_AGENT};

use authr_core::{context::AuthrContext, database::AuthDatabase};

use crate::error::ServerError;

/// Resolves the origin used when constructing email verification URLs.
pub fn request_origin(
    ctx: &AuthrContext<impl AuthDatabase + 'static>,
    req: &HttpRequest,
) -> Result<String, ServerError> {
    let connection = req.connection_info();

    let url = ctx
        .config()
        .base_url
        .resolve(Some(connection.host()), Some(connection.scheme()))
        .map_err(|_| ServerError::InvalidCallbackUrl)?;

    Ok(url.origin().ascii_serialization())
}

/// Extracts request metadata used when creating sessions.
pub fn request_metadata(req: &HttpRequest) -> (Option<String>, Option<String>) {
    let ip_address = req
        .connection_info()
        .realip_remote_addr()
        .map(str::to_owned);

    let user_agent = req
        .headers()
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    (ip_address, user_agent)
}
