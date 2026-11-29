use thiserror::Error;

#[derive(Debug, Error)]
pub enum OAuthError {
    #[error("Invalid OAuth provider configuration: {0}")]
    InvalidConfiguration(String),

    #[error("OAuth token request failed: {0}")]
    TokenRequest(String),

    #[error("OAuth user info request failed")]
    UserInfoRequest(#[source] reqwest::Error),

    #[error("OAuth HTTP client initialization failed")]
    HttpClientInitialization(#[source] reqwest::Error),
}
