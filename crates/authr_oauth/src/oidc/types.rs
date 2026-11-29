use url::Url;

use crate::OidcClaims;

/// Result of constructing an OIDC authorization request.
#[derive(Debug, Clone)]
pub struct OidcAuthorization {
    pub url: Url,
    pub nonce: String,
}

/// Authenticated identity returned by an OIDC provider.
#[derive(Debug, Clone)]
pub struct OidcIdentity {
    pub claims: OidcClaims,
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: Option<u64>,
    pub scopes: Vec<String>,
}
