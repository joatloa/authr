use openidconnect::{ClientId, CsrfToken, LogoutRequest, PostLogoutRedirectUrl, core::CoreIdToken};
use url::Url;

use crate::{OidcError, OidcMetadata};

/// Builds an RP-initiated logout URL.
///
/// Returns `Ok(None)` when the provider does not advertise an end-session
/// endpoint.
pub fn end_session_url(
    metadata: &OidcMetadata,
    client_id: &str,
    id_token_hint: Option<&CoreIdToken>,
    post_logout_redirect_uri: Option<&Url>,
    state: Option<&str>,
) -> Result<Option<Url>, OidcError> {
    let Some(endpoint) = metadata.end_session_endpoint() else {
        return Ok(None);
    };

    let mut request =
        LogoutRequest::from(endpoint.clone()).set_client_id(ClientId::new(client_id.to_owned()));

    if let Some(id_token_hint) = id_token_hint {
        request = request.set_id_token_hint(id_token_hint);
    }

    if let Some(redirect_uri) = post_logout_redirect_uri {
        let redirect_uri = PostLogoutRedirectUrl::new(redirect_uri.as_str().to_owned())
            .map_err(|error| OidcError::InvalidConfiguration(error.to_string()))?;

        request = request.set_post_logout_redirect_uri(redirect_uri);
    }

    if let Some(state) = state {
        request = request.set_state(CsrfToken::new(state.to_owned()));
    }

    Ok(Some(request.http_get_url()))
}
