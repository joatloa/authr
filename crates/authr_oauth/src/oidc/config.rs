use openidconnect::Scope;

/// Configuration for an OpenID Connect provider.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    issuer: String,
    scopes: Vec<Scope>,
}

impl OidcConfig {
    /// Creates an OIDC configuration with the standard OIDC scopes.
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            scopes: vec![
                Scope::new("openid".to_owned()),
                Scope::new("email".to_owned()),
                Scope::new("profile".to_owned()),
            ],
        }
    }

    /// Replaces the default scopes.
    ///
    /// The `openid` scope is always required and will be added if missing.
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = Scope>) -> Self {
        self.scopes = scopes.into_iter().collect();

        if !self.scopes.iter().any(|scope| scope.as_str() == "openid") {
            self.scopes.insert(0, Scope::new("openid".to_owned()));
        }

        self
    }

    /// Returns the configured issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the configured scopes.
    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }
}
