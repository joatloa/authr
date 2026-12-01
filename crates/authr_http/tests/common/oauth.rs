use std::sync::Arc;

use async_trait::async_trait;
use mockito::{Matcher, Mock, Server, ServerGuard};
use serde::Deserialize;

use authr_core::{config::AuthrConfig, context::AuthrContext};
use authr_database::redb::RedbDatabase;
use authr_oauth::oauth2::{
    AuthUrl, OAuthError, OAuthProvider, ProviderUser, Scope, SocialProviders, TokenUrl,
};

use crate::common::base_url;

use super::{create_context_with, create_database};

pub const TOKEN_RESPONSE: &str = r#"{
    "access_token": "test-access-token",
    "token_type": "Bearer",
    "expires_in": 3600,
    "refresh_token": "test-refresh-token",
    "scope": "profile email"
}"#;

pub const USER_INFO_RESPONSE: &str = r#"{
    "id": "provider-user-123",
    "name": "Test User",
    "email": "test@example.com",
    "image": "https://example.com/avatar.png",
    "email_verified": true
}"#;

pub const CLIENT_ID: &str = "test-client-id";
pub const CLIENT_SECRET: &str = "test-client-secret";
pub const ACCESS_TOKEN: &str = "test-access-token";

// ----- Provider user response

#[derive(Deserialize)]
struct TestUserInfo {
    id: String,
    name: Option<String>,
    email: Option<String>,
    image: Option<String>,
    email_verified: bool,
}

// ----- Test provider

pub struct TestProvider {
    client_id: String,
    client_secret: String,
    auth_url: AuthUrl,
    token_url: TokenUrl,
    scopes: Vec<Scope>,
    user_info_url: String,
}

impl TestProvider {
    fn new(server_url: &str) -> Self {
        Self {
            client_id: CLIENT_ID.to_owned(),
            client_secret: CLIENT_SECRET.to_owned(),
            auth_url: AuthUrl::new(format!("{server_url}/authorize")).unwrap(),
            token_url: TokenUrl::new(format!("{server_url}/token")).unwrap(),
            scopes: vec![
                Scope::new("profile".to_owned()),
                Scope::new("email".to_owned()),
            ],
            user_info_url: format!("{server_url}/userinfo"),
        }
    }
}

#[async_trait]
impl OAuthProvider for TestProvider {
    fn id(&self) -> &'static str {
        "test"
    }

    fn name(&self) -> &'static str {
        "Test Provider"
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

    async fn get_user_info(
        &self,
        http: &reqwest::Client,
        access_token: &str,
    ) -> Result<ProviderUser, OAuthError> {
        let response = http
            .get(&self.user_info_url)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(OAuthError::UserInfoRequest)?
            .error_for_status()
            .map_err(OAuthError::UserInfoRequest)?
            .json::<TestUserInfo>()
            .await
            .map_err(OAuthError::UserInfoRequest)?;

        Ok(ProviderUser {
            id: response.id,
            name: response.name,
            email: response.email,
            image: response.image,
            email_verified: response.email_verified,
        })
    }
}

// ----- Mock OAuth server

pub struct MockOAuth {
    server: ServerGuard,
    token_mock: Mock,
    user_info_mock: Mock,
    provider: Arc<TestProvider>,
}

impl MockOAuth {
    pub async fn new() -> Self {
        Self::with_responses(200, TOKEN_RESPONSE, 200, USER_INFO_RESPONSE).await
    }

    pub async fn with_responses(
        token_status: usize,
        token_body: impl Into<String>,
        user_info_status: usize,
        user_info_body: impl Into<String>,
    ) -> Self {
        let mut server = Server::new_async().await;

        let token_mock = server
            .mock("POST", "/token")
            .with_status(token_status)
            .with_header("content-type", "application/json")
            .with_body(token_body.into())
            .create_async()
            .await;

        let user_info_mock = server
            .mock("GET", "/userinfo")
            .match_header(
                "authorization",
                Matcher::Exact(format!("Bearer {ACCESS_TOKEN}")),
            )
            .with_status(user_info_status)
            .with_header("content-type", "application/json")
            .with_body(user_info_body.into())
            .create_async()
            .await;

        let provider = Arc::new(TestProvider::new(&server.url()));

        Self {
            server,
            token_mock,
            user_info_mock,
            provider,
        }
    }

    pub fn provider(&self) -> Arc<dyn OAuthProvider> {
        self.provider.clone()
    }

    pub async fn create_context(&self) -> AuthrContext<RedbDatabase> {
        let mut config = AuthrConfig::new(
            "Authr Tests",
            base_url(),
            "a-secure-test-secret-with-at-least-32-bytes",
        );

        config.social_providers = SocialProviders::new([self.provider()]);

        create_context_with(create_database().await, config).await
    }

    pub async fn assert_token_requested(&self) {
        self.token_mock.assert_async().await;
    }

    pub async fn assert_user_info_requested(&self) {
        self.user_info_mock.assert_async().await;
    }

    pub fn url(&self) -> String {
        self.server.url()
    }
}
