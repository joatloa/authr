use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};
use url::Url;

/// Resolves an optional callback URL.
///
/// Relative callback URLs are resolved against the trusted request origin.
/// Absolute callback URLs are preserved when they belong to a trusted origin.
///
/// Returns `None` when no callback URL is provided.
pub fn resolve_callback_url<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    request_origin: &str,
    callback_url: Option<&str>,
) -> Result<Option<String>, AuthrCoreError> {
    let Some(callback_url) = callback_url else {
        return Ok(None);
    };

    // ----- Validate Callback URL
    if !ctx.config().is_callback_allowed(callback_url) {
        return Err(AuthrCoreError::InvalidCallbackUrl);
    }

    // ----- Resolve Relative Callback URL
    if callback_url.starts_with('/') {
        let origin =
            Url::parse(request_origin).map_err(|_| AuthrCoreError::InvalidRequestOrigin)?;

        if !ctx
            .config()
            .is_origin_allowed(&origin.origin().ascii_serialization())
        {
            return Err(AuthrCoreError::InvalidRequestOrigin);
        }

        let callback = origin
            .join(callback_url)
            .map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

        return Ok(Some(callback.into()));
    }

    // ----- Preserve Absolute Callback URL
    let callback = Url::parse(callback_url).map_err(|_| AuthrCoreError::InvalidCallbackUrl)?;

    Ok(Some(callback.into()))
}
