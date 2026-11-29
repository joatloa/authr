use thiserror::Error;

#[derive(Debug, Error)]
pub enum OidcError {
    #[error("Invalid OIDC configuration: {0}")]
    InvalidConfiguration(String),

    #[error("OIDC discovery failed: {0}")]
    Discovery(String),

    #[error("OIDC authorization request failed: {0}")]
    Authorization(String),

    #[error("OIDC token request failed: {0}")]
    TokenRequest(String),

    #[error("OIDC provider did not return an ID token")]
    MissingIdToken,

    #[error("Invalid OIDC ID token: {0}")]
    InvalidIdToken(String),

    #[error("OIDC logout is not supported by this provider")]
    LogoutNotSupported,

    #[error("OIDC HTTP client initialization failed: {0}")]
    HttpClientInitialization(String),
}
