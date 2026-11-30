use std::borrow::Cow;

use oauth2::Scope;
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreIdToken},
};
use url::Url;

use crate::{
    OAuthProvider, OidcAuthorization, OidcClaims, OidcConfig, OidcError, OidcIdentity,
    OidcMetadata, end_session_url,
};

// ----- Discovered client type

type ConfiguredOidcClient = CoreClient<
    openidconnect::EndpointSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointMaybeSet,
    openidconnect::EndpointMaybeSet,
>;

/// OpenID Connect client configured for a specific provider.
pub struct OidcClient {
    client: ConfiguredOidcClient,
    config: OidcConfig,
    metadata: OidcMetadata,
    http: reqwest::Client,
}

impl OidcClient {
    // ----- Discovery

    /// Discovers and initializes an OIDC client from an OAuth provider.
    ///
    /// The provider must expose an OIDC configuration.
    pub async fn discover(provider: &dyn OAuthProvider) -> Result<Self, OidcError> {
        let config = provider
            .oidc_config()
            .ok_or_else(|| {
                OidcError::InvalidConfiguration(
                    "Provider does not support OpenID Connect".to_owned(),
                )
            })?
            .clone();

        let http = reqwest::Client::builder()
            // Do not follow redirects when making requests to discovered endpoints.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| OidcError::HttpClientInitialization(error.to_string()))?;

        let (metadata, provider_metadata) = OidcMetadata::discover(config.issuer(), &http).await?;

        let client = CoreClient::from_provider_metadata(
            provider_metadata,
            ClientId::new(provider.client_id().to_owned()),
            provider
                .client_secret()
                .map(|secret| ClientSecret::new(secret.to_owned())),
        );

        Ok(Self {
            client,
            config,
            metadata,
            http,
        })
    }

    // ----- Authorization URL

    // ----- Authorization URL

    /// Builds an OIDC authorization URL using the configured scopes.
    pub fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: PkceCodeChallenge,
        redirect_uri: &Url,
    ) -> Result<OidcAuthorization, OidcError> {
        self.authorization_url_with_scopes(state, nonce, code_challenge, redirect_uri, None)
    }

    /// Builds an OIDC authorization URL with an optional per-request scope override.
    pub fn authorization_url_with_scopes(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: PkceCodeChallenge,
        redirect_uri: &Url,
        scopes: Option<&[String]>,
    ) -> Result<OidcAuthorization, OidcError> {
        let redirect_uri = RedirectUrl::new(redirect_uri.as_str().to_owned())
            .map_err(|error| OidcError::InvalidConfiguration(error.to_string()))?;

        // The closures passed to authorize_url must be 'static.
        let state = state.to_owned();
        let request_nonce = nonce.to_owned();

        let mut request = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state),
                move || Nonce::new(request_nonce),
            )
            .set_redirect_uri(Cow::Owned(redirect_uri))
            .set_pkce_challenge(code_challenge);

        if let Some(scopes) = scopes {
            for scope in scopes {
                request = request.add_scope(Scope::new(scope.clone()));
            }
        } else {
            for scope in self.config.scopes() {
                request = request.add_scope(scope.clone());
            }
        }

        let (url, _, _) = request.url();

        Ok(OidcAuthorization {
            url,
            nonce: nonce.to_owned(),
        })
    }

    // ----- End Session

    /// Builds the provider's RP-initiated logout URL.
    ///
    /// Returns `Ok(None)` if the provider does not support RP-initiated logout.
    pub fn end_session_url(
        &self,
        id_token_hint: Option<&CoreIdToken>,
        post_logout_redirect_uri: Option<&Url>,
        state: Option<&str>,
    ) -> Result<Option<Url>, OidcError> {
        end_session_url(
            &self.metadata,
            self.client.client_id().as_str(),
            id_token_hint,
            post_logout_redirect_uri,
            state,
        )
    }

    // ----- Authorization Code Exchange

    /// Exchanges an authorization code and validates the returned ID token.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &Url,
        nonce: &str,
    ) -> Result<OidcIdentity, OidcError> {
        let redirect_uri = RedirectUrl::new(redirect_uri.as_str().to_owned())
            .map_err(|error| OidcError::InvalidConfiguration(error.to_string()))?;

        let token = self
            .client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|error| OidcError::TokenRequest(error.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(code_verifier.to_owned()))
            .set_redirect_uri(Cow::Owned(redirect_uri))
            .request_async(&self.http)
            .await
            .map_err(|error| OidcError::TokenRequest(error.to_string()))?;

        // An OIDC authorization-code response must contain an ID token.
        let id_token = token.id_token().ok_or(OidcError::MissingIdToken)?;

        // Verify signature, issuer, audience, expiry, and nonce.
        let verifier = self.client.id_token_verifier();
        let nonce = Nonce::new(nonce.to_owned());

        let verified_claims = id_token
            .claims(&verifier, &nonce)
            .map_err(|error| OidcError::InvalidIdToken(error.to_string()))?;

        // If the ID token contains an access-token hash, verify it too.
        if let Some(expected_hash) = verified_claims.access_token_hash() {
            let actual_hash = AccessTokenHash::from_token(
                token.access_token(),
                id_token
                    .signing_alg()
                    .map_err(|error| OidcError::InvalidIdToken(error.to_string()))?,
                id_token
                    .signing_key(&verifier)
                    .map_err(|error| OidcError::InvalidIdToken(error.to_string()))?,
            )
            .map_err(|error| OidcError::InvalidIdToken(error.to_string()))?;

            if actual_hash != *expected_hash {
                return Err(OidcError::InvalidIdToken(
                    "Access token hash does not match".to_owned(),
                ));
            }
        }

        let claims = OidcClaims {
            subject: verified_claims.subject().as_str().to_owned(),
            email: verified_claims
                .email()
                .map(|email| email.as_str().to_owned()),
            email_verified: verified_claims.email_verified(),
            name: verified_claims
                .name()
                .and_then(|name| name.get(None))
                .map(|name| name.as_str().to_owned()),
            picture: verified_claims
                .picture()
                .and_then(|picture| picture.get(None))
                .map(|picture| picture.as_str().to_owned()),
        };

        let scopes = token
            .scopes()
            .map(|scopes| scopes.iter().map(|scope| scope.to_string()).collect())
            .unwrap_or_default();

        Ok(OidcIdentity {
            claims,
            id_token: id_token.to_string(),
            access_token: token.access_token().secret().to_owned(),
            refresh_token: token.refresh_token().map(|token| token.secret().to_owned()),
            expires_in: token.expires_in().map(|duration| duration.as_secs()),
            scopes,
        })
    }

    // ----- Metadata

    /// Returns the discovered provider metadata.
    pub fn metadata(&self) -> &OidcMetadata {
        &self.metadata
    }

    /// Returns the OIDC configuration.
    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    // ----- HTTP Client

    /// Returns the HTTP client used for OIDC requests.
    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }
}
