use std::sync::Arc;

use async_trait::async_trait;
use mockito::{Mock, Server, ServerGuard};

use authr_core::{config::AuthrConfig, context::AuthrContext};
use authr_database::redb::RedbDatabase;
use authr_oauth::{
    AuthUrl, OAuthError, OAuthProvider, OidcConfig, ProviderUser, Scope, SocialProviders, TokenUrl,
};

use crate::common::{create_context_with, create_database};

pub const CLIENT_ID: &str = "test-client-id";
pub const CLIENT_SECRET: &str = "test-client-secret";

struct TestOidcProvider {
    client_id: String,
    client_secret: String,
    auth_url: AuthUrl,
    token_url: TokenUrl,
    scopes: Vec<Scope>,
    oidc_config: OidcConfig,
}

impl TestOidcProvider {
    fn new(server_url: &str) -> Self {
        Self {
            client_id: CLIENT_ID.to_owned(),
            client_secret: CLIENT_SECRET.to_owned(),
            auth_url: AuthUrl::new(format!("{server_url}/authorize")).unwrap(),
            token_url: TokenUrl::new(format!("{server_url}/token")).unwrap(),
            scopes: vec![
                Scope::new("openid".to_owned()),
                Scope::new("email".to_owned()),
                Scope::new("profile".to_owned()),
            ],
            oidc_config: OidcConfig::new(server_url),
        }
    }
}

#[async_trait]
impl OAuthProvider for TestOidcProvider {
    fn id(&self) -> &'static str {
        "test-oidc"
    }

    fn name(&self) -> &'static str {
        "Test OIDC Provider"
    }

    fn client_id(&self) -> &str {
        &self.client_id
    }

    fn client_secret(&self) -> Option<&str> {
        Some(&self.client_secret)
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
        _http: &reqwest::Client,
        _access_token: &str,
    ) -> Result<ProviderUser, OAuthError> {
        unreachable!("User info is not needed for sign-out tests")
    }
}

// ----- Mock OIDC server

pub struct MockOidc {
    server: ServerGuard,
    metadata_mock: Mock,
    jwks_mock: Mock,
    provider: Arc<TestOidcProvider>,
}

impl MockOidc {
    pub async fn new() -> Self {
        Self::with_end_session_endpoint(true).await
    }

    pub async fn without_end_session_endpoint() -> Self {
        Self::with_end_session_endpoint(false).await
    }

    async fn with_end_session_endpoint(include_logout_endpoint: bool) -> Self {
        let mut server = Server::new_async().await;
        let server_url = server.url();

        let metadata = serde_json::json!({
            "issuer": server_url,
            "authorization_endpoint": format!("{server_url}/authorize"),
            "token_endpoint": format!("{server_url}/token"),
            "userinfo_endpoint": format!("{server_url}/userinfo"),
            "jwks_uri": format!("{server_url}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "email", "profile"],
            "end_session_endpoint": include_logout_endpoint
                .then(|| format!("{server_url}/logout")),
        });

        let metadata_mock = server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(metadata.to_string())
            .create_async()
            .await;

        let jwks_mock = server
            .mock("GET", "/jwks")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"keys":[]}"#)
            .create_async()
            .await;

        let provider = Arc::new(TestOidcProvider::new(&server_url));

        Self {
            server,
            metadata_mock,
            jwks_mock,
            provider,
        }
    }

    pub fn provider(&self) -> Arc<dyn OAuthProvider> {
        self.provider.clone()
    }

    pub async fn create_context(&self) -> AuthrContext<RedbDatabase> {
        let mut config = AuthrConfig::new(
            "Authr Tests",
            "https://auth.example.com",
            "a-secure-test-secret-with-at-least-32-bytes",
        );

        config.social_providers = SocialProviders::new([self.provider()]);

        create_context_with(create_database().await, config).await
    }

    pub fn url(&self) -> String {
        self.server.url()
    }

    pub async fn assert_discovery_requested(&self) {
        self.metadata_mock.assert_async().await;
    }
}
