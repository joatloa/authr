use url::Url;

use authr_core::config::AuthrConfig;

use super::AuthUtilityError;

// -------------------- Callback Resolution --------------------

/// Resolves an optional callback URL.
///
/// Relative callback URLs are resolved against the trusted request origin.
/// Absolute callback URLs are preserved when they belong to a trusted origin.
///
/// Returns `None` when no callback URL is provided.
pub fn resolve_callback_url(
    authr_cfg: &AuthrConfig,
    request_origin: &str,
    callback_url: Option<&str>,
) -> Result<Option<String>, AuthUtilityError> {
    let Some(callback_url) = callback_url else {
        return Ok(None);
    };

    if !authr_cfg.is_callback_allowed(callback_url) {
        return Err(AuthUtilityError::InvalidCallbackUrl);
    }

    if callback_url.starts_with('/') {
        let origin =
            Url::parse(request_origin).map_err(|_| AuthUtilityError::InvalidRequestOrigin)?;

        if !authr_cfg.is_origin_allowed(&origin.origin().ascii_serialization()) {
            return Err(AuthUtilityError::InvalidRequestOrigin);
        }

        let callback = origin
            .join(callback_url)
            .map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

        return Ok(Some(callback.into()));
    }

    let callback = Url::parse(callback_url).map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

    Ok(Some(callback.into()))
}

// -------------------- Verification URL Construction --------------------

/// Builds the email verification URL.
///
/// Expects `request_origin` and `callback_url` to have already been resolved
/// against the configured base URL.
pub fn build_verify_email_url(
    request_origin: &str,
    base_path: &str,
    token: &str,
    callback_url: Option<&str>,
) -> Result<String, AuthUtilityError> {
    let mut verification_url =
        Url::parse(request_origin).map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

    {
        let mut segments = verification_url
            .path_segments_mut()
            .map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("verify-email");
    }

    {
        let mut query = verification_url.query_pairs_mut();
        query.append_pair("token", token);

        if let Some(callback_url) = callback_url {
            query.append_pair("callbackURL", callback_url);
        }
    }

    Ok(verification_url.into())
}

/// Builds the password reset callback URL.
pub fn build_password_reset_url(
    request_origin: &str,
    base_path: &str,
    token: &str,
    callback_url: Option<&str>,
) -> Result<String, AuthUtilityError> {
    let mut reset_url =
        Url::parse(request_origin).map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

    {
        let mut segments = reset_url
            .path_segments_mut()
            .map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("reset-password");
        segments.push(token);
    }

    if let Some(callback_url) = callback_url {
        reset_url
            .query_pairs_mut()
            .append_pair("callbackURL", callback_url);
    }

    Ok(reset_url.into())
}

/// Builds the delete-user verification URL.
pub fn build_delete_user_url(
    request_origin: &str,
    base_path: &str,
    token: &str,
    callback_url: Option<&str>,
) -> Result<Url, AuthUtilityError> {
    let mut delete_url =
        Url::parse(request_origin).map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

    {
        let mut segments = delete_url
            .path_segments_mut()
            .map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("delete-user");
        segments.push("callback");
    }

    {
        let mut query = delete_url.query_pairs_mut();
        query.append_pair("token", token);

        if let Some(callback_url) = callback_url {
            query.append_pair("callbackURL", callback_url);
        }
    }

    Ok(delete_url)
}

// -------------------- OAuth Callback URL Construction --------------------

/// Builds the OAuth callback URL for the specified provider.
pub fn get_provider_callback_url(
    request_origin: &str,
    base_path: &str,
    provider_id: &str,
) -> Result<Url, AuthUtilityError> {
    let mut url = Url::parse(request_origin).map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| AuthUtilityError::InvalidCallbackUrl)?;

        segments.pop_if_empty();
        segments.extend(base_path.split('/').filter(|segment| !segment.is_empty()));
        segments.push("callback");
        segments.push(provider_id);
    }

    Ok(url)
}
