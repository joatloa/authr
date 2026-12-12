use std::collections::HashMap;

use email_address::EmailAddress;

use authr_oauth::{OAuth2Client, OidcClient};

use super::config::AuthPluginConfig;

pub struct AuthPluginContext {
    pub config: AuthPluginConfig,
    pub oauth2_clients: HashMap<String, OAuth2Client>,
    pub oidc_clients: HashMap<String, OidcClient>,
}

impl AuthPluginContext {
    pub async fn new(config: AuthPluginConfig) -> Result<Self, String> {
        let mut oauth2_clients = HashMap::new();
        let mut oidc_clients = HashMap::new();

        for (provider_id, provider) in config.social_providers.iter() {
            let oauth2_client = OAuth2Client::new(provider.clone()).map_err(|error| {
                tracing::error!(provider = %provider_id, error = %error, "Failed to initialize OAuth2 client");

                "OAuth provider initialization failed".to_string()
            })?;
            oauth2_clients.insert(provider_id.clone(), oauth2_client);

            if provider.oidc_config().is_some() {
                let oidc_client =
                    OidcClient::discover(provider.as_ref())
                        .await
                        .map_err(|error| {
                            tracing::error!(provider = %provider_id, error = %error, "Failed to discover OIDC provider metadata");
                            "OIDC provider initialization failed".to_string()
                        })?;
                oidc_clients.insert(provider_id.clone(), oidc_client);
            }
        }

        Ok(Self {
            config,
            oauth2_clients,
            oidc_clients,
        })
    }

    // ---- Oauth/OIDC getters

    pub fn oauth2_client(&self, provider_id: &str) -> Option<&OAuth2Client> {
        self.oauth2_clients.get(provider_id)
    }
    pub fn oidc_client(&self, provider_id: &str) -> Option<&OidcClient> {
        self.oidc_clients.get(provider_id)
    }

    // ---- Validation

    pub fn is_email_valid(&self, email: &str) -> bool {
        EmailAddress::is_valid(email)
    }
    pub fn is_password_valid(&self, password: &str) -> bool {
        let policy = &self.config.authentication.email_and_password;
        let length = password.chars().count();
        length >= policy.min_password_length && length <= policy.max_password_length
    }
    pub fn is_name_valid(&self, name: &str) -> bool {
        !name.trim().is_empty()
    }
}
