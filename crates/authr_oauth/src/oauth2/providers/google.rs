use async_trait::async_trait;
use oauth2::{AuthUrl, Scope, TokenUrl};

use serde::Deserialize;

use crate::{OAuthError, OAuthProvider, OidcConfig, ProviderUser};

// -------------------- Google Provider --------------------

const AUTHORIZATION_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const USER_INFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

#[derive(Debug, Clone)]
pub struct GoogleProvider {
    client_id: String,
    client_secret: Option<String>,
    auth_url: AuthUrl,
    token_url: TokenUrl,
    scopes: Vec<Scope>,

    oidc_config: OidcConfig,
}

impl GoogleProvider {
    /// Creates a Google OAuth provider with a client secret.
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::build(client_id.into(), Some(client_secret.into()))
    }

    /// Creates a public Google OAuth client without a client secret.
    pub fn new_public(client_id: impl Into<String>) -> Self {
        Self::build(client_id.into(), None)
    }

    /// Overrides the discovery issuer, primarily for compatible provider proxies.
    pub fn with_oidc_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.oidc_config = OidcConfig::new(issuer);
        self
    }

    // ----- Build

    fn build(client_id: String, client_secret: Option<String>) -> Self {
        Self {
            client_id,
            client_secret,
            auth_url: AuthUrl::new(AUTHORIZATION_URL.to_owned())
                .expect("Invalid Google authorization URL"),
            token_url: TokenUrl::new(TOKEN_URL.to_owned()).expect("Invalid Google token URL"),
            scopes: vec![
                Scope::new("https://www.googleapis.com/auth/userinfo.email".into()),
                Scope::new("https://www.googleapis.com/auth/userinfo.profile".into()),
            ],
            oidc_config: OidcConfig::new("https://accounts.google.com"),
        }
    }
}

// -------------------- Google User Info --------------------

#[derive(Deserialize)]
struct GoogleUserInfo {
    id: String,
    name: Option<String>,
    email: Option<String>,
    picture: Option<String>,
    verified_email: Option<bool>,
}

impl From<GoogleUserInfo> for ProviderUser {
    fn from(user: GoogleUserInfo) -> Self {
        Self {
            id: user.id,
            name: user.name,
            email: user.email,
            image: user.picture,
            email_verified: user.verified_email.unwrap_or(false),
        }
    }
}

// -------------------- OAuthProvider Implementation --------------------

#[async_trait]
impl OAuthProvider for GoogleProvider {
    fn id(&self) -> &'static str {
        "google"
    }

    fn name(&self) -> &'static str {
        "Google"
    }

    fn client_id(&self) -> &str {
        &self.client_id
    }

    fn client_secret(&self) -> Option<&str> {
        self.client_secret.as_deref()
    }

    fn auth_url(&self) -> &AuthUrl {
        &self.auth_url
    }

    fn token_url(&self) -> &TokenUrl {
        &self.token_url
    }

    fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    fn oidc_config(&self) -> Option<&OidcConfig> {
        Some(&self.oidc_config)
    }

    async fn get_user_info(
        &self,
        http: &reqwest::Client,
        access_token: &str,
    ) -> Result<ProviderUser, OAuthError> {
        let user = http
            .get(USER_INFO_URL)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(OAuthError::UserInfoRequest)?
            .error_for_status()
            .map_err(OAuthError::UserInfoRequest)?
            .json::<GoogleUserInfo>()
            .await
            .map_err(OAuthError::UserInfoRequest)?;

        Ok(user.into())
    }
}
