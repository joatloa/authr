use std::sync::Arc;

use oauth2::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointNotSet, EndpointSet,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RefreshToken,
    basic::{BasicClient, BasicTokenResponse},
};
use url::Url;

use crate::{OAuthError, OAuthProvider, ProviderUser};

/// OAuth2 client configured for a specific provider.
pub struct OAuth2Client {
    provider: Arc<dyn OAuthProvider>,
    http: reqwest::Client,
}

// ----- Configured OAuth2 client type
type ConfiguredOAuth2Client =
    BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

impl OAuth2Client {
    /// Creates an OAuth2 client for the specified provider.
    pub fn new(provider: Arc<dyn OAuthProvider>) -> Result<Self, OAuthError> {
        let http = reqwest::Client::builder()
            // Following redirects can expose the client to SSRF vulnerabilities.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(OAuthError::HttpClientInitialization)?;

        Ok(Self { provider, http })
    }

    // ----- Build OAuth2 client
    fn build_client(
        &self,
        redirect_uri: Option<&Url>,
    ) -> Result<ConfiguredOAuth2Client, OAuthError> {
        let client = BasicClient::new(ClientId::new(self.provider.client_id().to_owned()))
            .set_auth_uri(self.provider.auth_url().clone())
            .set_token_uri(self.provider.token_url().clone());

        let client = if let Some(secret) = self.provider.client_secret() {
            client.set_client_secret(ClientSecret::new(secret.to_owned()))
        } else {
            client
        };

        let client = if let Some(redirect_uri) = redirect_uri {
            let redirect_uri = RedirectUrl::new(redirect_uri.as_str().to_owned())
                .map_err(|error| OAuthError::InvalidConfiguration(error.to_string()))?;

            client.set_redirect_uri(redirect_uri)
        } else {
            client
        };

        Ok(client)
    }

    // ----- Authorization URL
    /// Builds the authorization URL for the specified login transaction.
    pub fn authorization_url(
        &self,
        state: &str,
        code_challenge: PkceCodeChallenge,
        redirect_uri: &Url,
    ) -> Result<Url, OAuthError> {
        self.authorization_url_with_scopes(state, code_challenge, redirect_uri, None)
    }

    /// Builds an authorization URL with an optional per-request scope override.
    pub fn authorization_url_with_scopes(
        &self,
        state: &str,
        code_challenge: PkceCodeChallenge,
        redirect_uri: &Url,
        scopes: Option<&[String]>,
    ) -> Result<Url, OAuthError> {
        let client = self.build_client(Some(redirect_uri))?;

        let mut request = client.authorize_url(|| CsrfToken::new(state.to_owned()));

        if let Some(scopes) = scopes {
            for scope in scopes {
                request = request.add_scope(oauth2::Scope::new(scope.clone()));
            }
        } else {
            for scope in self.provider.scopes() {
                request = request.add_scope(scope.clone());
            }
        }

        let (url, _) = request.set_pkce_challenge(code_challenge).url();

        Ok(url)
    }

    /// Builds an authorization URL with optional scopes and OIDC nonce.
    pub fn authorization_url_with_options(
        &self,
        state: &str,
        code_challenge: PkceCodeChallenge,
        redirect_uri: &Url,
        scopes: Option<&[String]>,
        nonce: Option<&str>,
    ) -> Result<Url, OAuthError> {
        let client = self.build_client(Some(redirect_uri))?;

        let mut request = client.authorize_url(|| CsrfToken::new(state.to_owned()));

        if let Some(scopes) = scopes {
            for scope in scopes {
                request = request.add_scope(oauth2::Scope::new(scope.clone()));
            }
        } else {
            for scope in self.provider.scopes() {
                request = request.add_scope(scope.clone());
            }
        }

        if let Some(nonce) = nonce {
            request = request.add_extra_param("nonce", nonce);
        }

        let (url, _) = request.set_pkce_challenge(code_challenge).url();

        Ok(url)
    }

    // ----- Authorization Code Exchange
    /// Exchanges an authorization code for OAuth tokens.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &Url,
    ) -> Result<BasicTokenResponse, OAuthError> {
        let client = self.build_client(Some(redirect_uri))?;

        let token = client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .set_pkce_verifier(PkceCodeVerifier::new(code_verifier.to_owned()))
            .request_async(&self.http)
            .await
            .map_err(|error| OAuthError::TokenRequest(error.to_string()))?;

        Ok(token)
    }

    // ----- Refresh Access Token
    /// Exchanges a refresh token for a new access token.
    pub async fn refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<BasicTokenResponse, OAuthError> {
        let client = self.build_client(None)?;

        let token = client
            .exchange_refresh_token(&RefreshToken::new(refresh_token.to_owned()))
            .request_async(&self.http)
            .await
            .map_err(|error| OAuthError::TokenRequest(error.to_string()))?;

        Ok(token)
    }

    // ----- User Info
    /// Retrieves the authenticated user's profile from the provider.
    pub async fn get_user_info(&self, access_token: &str) -> Result<ProviderUser, OAuthError> {
        self.provider.get_user_info(&self.http, access_token).await
    }

    // ----- Provider
    /// Returns the configured provider.
    pub fn provider(&self) -> &dyn OAuthProvider {
        self.provider.as_ref()
    }
}
