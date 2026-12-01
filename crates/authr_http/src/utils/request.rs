use actix_web::{HttpRequest, http::header::USER_AGENT};

use url::Url;

use crate::error::ServerError;

/// Extracts the origin from the incoming HTTP request.
pub fn request_origin(req: &HttpRequest) -> Result<String, ServerError> {
    let connection = req.connection_info();

    let url = Url::parse(&format!("{}://{}", connection.scheme(), connection.host()))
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
