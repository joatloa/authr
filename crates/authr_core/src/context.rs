use std::{collections::HashMap, sync::Arc};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use chrono::{Duration, Utc};
use email_address::EmailAddress;
use rand::rngs::OsRng;

use authr_common::types::Session;
use authr_oauth::{OAuth2Client, OidcClient};

use crate::{
    config::AuthrConfig,
    crypto::{AuthrSecrets, create_argon},
    database::AuthDatabase,
    error::AuthrCoreError,
    store::AuthrStore,
};

// -------------------- Authr Context --------------------

/// Shared, framework-independent authentication runtime state.
pub struct AuthrContext<D: AuthDatabase + 'static> {
    config: AuthrConfig,
    store: AuthrStore<D>,

    argon: Argon2<'static>,
    secrets: Arc<AuthrSecrets>,

    oauth2_clients: HashMap<String, OAuth2Client>,
    oidc_clients: HashMap<String, OidcClient>,
}

impl<D: AuthDatabase + 'static> AuthrContext<D> {
    // -------------------- Initialization --------------------

    /// Initializes the authentication runtime and its configured OAuth clients.
    pub async fn new(database: Arc<D>, config: AuthrConfig) -> Result<Self, AuthrCoreError> {
        config.validate()?;

        // ----- Build Context
        let secrets = Arc::new(AuthrSecrets::new(&config.secret));

        let store = AuthrStore::new(
            database,
            secrets.clone(),
            config.security.account.encrypt_oauth_tokens,
        );
        let argon = create_argon();

        let mut oauth2_clients = HashMap::new();
        let mut oidc_clients = HashMap::new();

        for (provider_id, provider) in config.social_providers.iter() {
            let oauth2_client = OAuth2Client::new(provider.clone()).map_err(|error| {
                tracing::error!(provider = %provider_id, error = %error, "Failed to initialize OAuth2 client");
                AuthrCoreError::ProviderInitialization
            })?;
            oauth2_clients.insert(provider_id.clone(), oauth2_client);

            if provider.oidc_config().is_some() {
                let oidc_client = OidcClient::discover(provider.as_ref()).await.map_err(|error| {
                    tracing::error!(provider = %provider_id, error = %error, "Failed to discover OIDC provider metadata");
                    AuthrCoreError::ProviderInitialization
                })?;
                oidc_clients.insert(provider_id.clone(), oidc_client);
            }
        }

        Ok(Self {
            config,
            store,
            argon,
            secrets,
            oauth2_clients,
            oidc_clients,
        })
    }

    // -------------------- Accessors --------------------

    pub fn store(&self) -> &AuthrStore<D> {
        &self.store
    }
    pub fn config(&self) -> &AuthrConfig {
        &self.config
    }
    pub fn argon(&self) -> &Argon2<'static> {
        &self.argon
    }
    pub fn secrets(&self) -> &AuthrSecrets {
        &self.secrets
    }
    pub fn oauth2_client(&self, provider_id: &str) -> Option<&OAuth2Client> {
        self.oauth2_clients.get(provider_id)
    }
    pub fn oidc_client(&self, provider_id: &str) -> Option<&OidcClient> {
        self.oidc_clients.get(provider_id)
    }

    // -------------------- Validation --------------------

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

    // -------------------- Sessions --------------------

    /// Returns the lifetime for a newly created session.
    pub fn session_lifetime(&self, remember_me: bool) -> Duration {
        let configured = self.config.security.session.expires_in;

        if remember_me {
            configured
        } else {
            configured.min(Duration::days(1))
        }
    }

    /// Refreshes a session when its update age has elapsed.
    ///
    /// Returns `None` if the session no longer exists or has expired.
    pub async fn refresh_session(
        &self,
        mut session: Session,
    ) -> Result<Option<(Session, bool)>, AuthrCoreError> {
        let config = &self.config.security.session;

        let now = Utc::now();

        // Never refresh an expired session.
        if session.expires_at <= now {
            return Ok(None);
        }

        // Refreshing is disabled.
        if config.disable_refresh {
            return Ok(Some((session, false)));
        }

        // Session does not need refreshing yet.
        if now.signed_duration_since(session.updated_at) < config.update_age {
            return Ok(Some((session, false)));
        }

        // Extend the session using the configured lifetime.
        session.expires_at = now + config.expires_in;

        let Some(updated) = self.store.update_session(session).await? else {
            return Ok(None);
        };

        Ok(Some((updated, true)))
    }

    /// Determines whether a session is still considered fresh.
    pub fn is_session_fresh(&self, session: &Session) -> bool {
        Utc::now().signed_duration_since(session.created_at)
            < self.config.security.session.fresh_age
    }

    // -------------------- Password Hashing --------------------

    pub async fn hash_password(&self, password: String) -> Result<String, AuthrCoreError> {
        let argon = self.argon.clone();
        tokio::task::spawn_blocking(move || {
            let salt = SaltString::generate(&mut OsRng);
            argon
                .hash_password(password.as_bytes(), &salt)
                .map(|hash| hash.to_string())
                .map_err(|_| AuthrCoreError::PasswordHashingFailed)
        })
        .await
        .map_err(|_| AuthrCoreError::PasswordHashingFailed)?
    }

    pub async fn verify_password(
        &self,
        password: String,
        hash: String,
    ) -> Result<bool, AuthrCoreError> {
        let argon = self.argon.clone();
        tokio::task::spawn_blocking(move || {
            let parsed_hash =
                PasswordHash::new(&hash).map_err(|_| AuthrCoreError::PasswordVerificationFailed)?;
            Ok(argon
                .verify_password(password.as_bytes(), &parsed_hash)
                .is_ok())
        })
        .await
        .map_err(|_| AuthrCoreError::PasswordVerificationFailed)?
    }
}
