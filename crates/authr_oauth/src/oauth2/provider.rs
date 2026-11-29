use async_trait::async_trait;
use oauth2::{AuthUrl, Scope, TokenUrl};

use crate::{OAuthError, OidcConfig, ProviderUser};

#[async_trait]
/// Provider configuration and provider-specific operations for OAuth 2.0.
pub trait OAuthProvider: Send + Sync {
    /// Returns the provider's unique identifier.
    fn id(&self) -> &'static str;

    /// Returns the provider's display name.
    fn name(&self) -> &'static str;

    /// Returns the OAuth client identifier.
    fn client_id(&self) -> &str;

    /// Returns the OAuth client secret, if required.
    fn client_secret(&self) -> Option<&str>;

    /// Returns the provider's authorization endpoint.
    fn auth_url(&self) -> &AuthUrl;

    /// Returns the provider's token endpoint.
    fn token_url(&self) -> &TokenUrl;

    /// Returns the default scopes requested from the provider.
    fn scopes(&self) -> &[Scope];

    /// Returns the OIDC configuration when this provider supports OIDC.
    fn oidc_config(&self) -> Option<&OidcConfig> {
        None
    }

    /// Retrieves the authenticated user's profile.
    async fn get_user_info(
        &self,
        http: &reqwest::Client,
        access_token: &str,
    ) -> Result<ProviderUser, OAuthError>;
}
