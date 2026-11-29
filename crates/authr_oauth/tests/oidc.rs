use authr_oauth::OidcConfig;
use openidconnect::Scope;

#[test]
fn default_scopes_include_openid_email_and_profile() {
    let config = OidcConfig::new("https://identity.example.com");

    let scopes: Vec<_> = config.scopes().iter().map(|scope| scope.as_str()).collect();

    assert!(scopes.contains(&"openid"));
    assert!(scopes.contains(&"email"));
    assert!(scopes.contains(&"profile"));
}

#[test]
fn custom_scopes_are_applied() {
    let config = OidcConfig::new("https://identity.example.com").with_scopes([
        Scope::new("openid".into()),
        Scope::new("custom-scope".into()),
    ]);

    let scopes: Vec<_> = config.scopes().iter().map(|scope| scope.as_str()).collect();

    assert!(scopes.contains(&"openid"));
    assert!(scopes.contains(&"custom-scope"));
    assert!(!scopes.contains(&"email"));
    assert!(!scopes.contains(&"profile"));
}

#[test]
fn custom_scopes_add_openid_when_missing() {
    let config =
        OidcConfig::new("https://identity.example.com").with_scopes([Scope::new("email".into())]);

    let scopes: Vec<_> = config.scopes().iter().map(|scope| scope.as_str()).collect();

    assert!(scopes.contains(&"openid"));
    assert!(scopes.contains(&"email"));
}

#[test]
fn custom_scopes_preserve_existing_openid() {
    let config = OidcConfig::new("https://identity.example.com")
        .with_scopes([Scope::new("openid".into()), Scope::new("email".into())]);

    let openid_count = config
        .scopes()
        .iter()
        .filter(|scope| scope.as_str() == "openid")
        .count();

    assert_eq!(openid_count, 1);
}

#[test]
fn custom_scopes_can_be_empty() {
    let config = OidcConfig::new("https://identity.example.com").with_scopes([]);

    assert_eq!(config.scopes().len(), 1);
    assert_eq!(config.scopes()[0].as_str(), "openid");
}
