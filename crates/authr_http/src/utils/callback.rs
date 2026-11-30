use url::Url;

use crate::error::ServerError;

pub fn validate_callback_url(
    callback_url: Option<&str>,
    request_origin: &str,
) -> Result<Option<String>, ServerError> {
    let Some(callback_url) = callback_url else {
        return Ok(None);
    };

    let origin_url = Url::parse(request_origin).map_err(|_| ServerError::InvalidCallbackUrl)?;

    let callback = origin_url
        .join(callback_url)
        .map_err(|_| ServerError::InvalidCallbackUrl)?;

    if callback.origin() != origin_url.origin() || !matches!(callback.scheme(), "http" | "https") {
        return Err(ServerError::InvalidCallbackUrl);
    }

    Ok(Some(callback.to_string()))
}
