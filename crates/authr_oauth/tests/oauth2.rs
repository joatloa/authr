use std::sync::Arc;

use async_trait::async_trait;
use authr_oauth::{
    OAuth2Client, OAuthError, OAuthProvider, ProviderUser, generate_pkce_pair,
    oauth2::{AuthUrl, Scope, TokenUrl},
};
use url::Url;

struct TestProvider {
    scopes: Vec<Scope>,
}

impl TestProvider {
    fn new() -> Self {
        Self {
            scopes: vec![Scope::new("profile".into()), Scope::new("email".into())],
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
        "test-client-id"
    }

    fn client_secret(&self) -> Option<&str> {
        Some("test-client-secret")
    }

    fn auth_url(&self) -> &AuthUrl {
        static URL: std::sync::OnceLock<AuthUrl> = std::sync::OnceLock::new();
        URL.get_or_init(|| AuthUrl::new("https://provider.example.com/authorize".into()).unwrap())
    }

    fn token_url(&self) -> &TokenUrl {
        static URL: std::sync::OnceLock<TokenUrl> = std::sync::OnceLock::new();
        URL.get_or_init(|| TokenUrl::new("https://provider.example.com/token".into()).unwrap())
    }

    fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    async fn get_user_info(
        &self,
        _http: &reqwest::Client,
        _access_token: &str,
    ) -> Result<ProviderUser, OAuthError> {
        Ok(ProviderUser {
            id: "provider-user-123".into(),
            name: Some("Test User".into()),
            email: Some("user@example.com".into()),
            image: None,
            email_verified: true,
        })
    }
}

fn client() -> OAuth2Client {
    OAuth2Client::new(Arc::new(TestProvider::new())).unwrap()
}

fn redirect_uri() -> Url {
    Url::parse("https://app.example.com/auth/callback").unwrap()
}

fn query_parameter<'a>(url: &'a Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

#[test]
fn authorization_url_contains_required_parameters() {
    let client = client();
    let (challenge, _) = generate_pkce_pair();

    let url = client
        .authorization_url("test-state", challenge, &redirect_uri())
        .unwrap();

    assert_eq!(
        url.origin().ascii_serialization(),
        "https://provider.example.com"
    );
    assert_eq!(url.path(), "/authorize");

    assert_eq!(
        query_parameter(&url, "client_id").as_deref(),
        Some("test-client-id")
    );
    assert_eq!(
        query_parameter(&url, "state").as_deref(),
        Some("test-state")
    );
    assert!(query_parameter(&url, "code_challenge").is_some());
    assert_eq!(
        query_parameter(&url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert_eq!(
        query_parameter(&url, "redirect_uri").as_deref(),
        Some("https://app.example.com/auth/callback")
    );
}

#[test]
fn authorization_url_uses_provider_scopes() {
    let client = client();
    let (challenge, _) = generate_pkce_pair();

    let url = client
        .authorization_url("test-state", challenge, &redirect_uri())
        .unwrap();

    let scope = query_parameter(&url, "scope").unwrap();

    assert!(scope.split_whitespace().any(|value| value == "profile"));
    assert!(scope.split_whitespace().any(|value| value == "email"));
}

#[test]
fn authorization_url_uses_scope_override() {
    let client = client();
    let (challenge, _) = generate_pkce_pair();

    let scopes = vec!["openid".into(), "custom-scope".into()];

    let url = client
        .authorization_url_with_scopes("test-state", challenge, &redirect_uri(), Some(&scopes))
        .unwrap();

    let scope = query_parameter(&url, "scope").unwrap();
    let scopes: Vec<_> = scope.split_whitespace().collect();

    assert!(scopes.contains(&"openid"));
    assert!(scopes.contains(&"custom-scope"));
    assert!(!scopes.contains(&"profile"));
    assert!(!scopes.contains(&"email"));
}

#[test]
fn authorization_url_handles_nonce() {
    let client = client();
    let (challenge, _) = generate_pkce_pair();

    let url = client
        .authorization_url_with_options(
            "test-state",
            challenge,
            &redirect_uri(),
            None,
            Some("test-nonce"),
        )
        .unwrap();

    assert_eq!(
        query_parameter(&url, "nonce").as_deref(),
        Some("test-nonce")
    );

    let (challenge, _) = generate_pkce_pair();

    let url = client
        .authorization_url_with_options("test-state", challenge, &redirect_uri(), None, None)
        .unwrap();

    assert_eq!(query_parameter(&url, "nonce"), None);
}
