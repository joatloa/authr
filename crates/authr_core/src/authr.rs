//! Builder and initialization pipeline for an Authr router.
//!
//! [`Authr`] provides a fluent API for configuring Authr, registering plugins,
//! and initializing the application. Building validates the configuration,
//! initializes shared resources and plugins, and returns a configured Uniroute
//! router.

use std::{collections::HashSet, sync::Arc};

use uniroute::{HttpResponse, OpenApiConfig, Router, UnirouteError};

use crate::{
    config::{AuthrConfig, RateLimitConfig},
    crypto::{AuthrCrypto, AuthrCryptoConfig},
    error::AuthrError,
    middleware::{self, RateLimiter},
    plugin::{Plugin, PluginContext},
    store::AuthrStore,
};

/// Builder for configuring and initializing an Authr instance.
///
/// `Authr` combines application configuration, a shared store, plugins,
/// rate limiting, and cryptographic operations into a Uniroute router.
///
/// Builder methods can be called in any order. The configuration is validated
/// and the registered plugins are initialized when [`build`](Self::build) is
/// called.
///
/// The generic parameter `P` represents the application's underlying
/// connection-pool type.
pub struct Authr<P>
where
    P: Send + Sync + 'static,
{
    config: Option<AuthrConfig>,
    rate_limit: Option<RateLimitConfig>,
    pool: Option<Arc<P>>,
    plugins: Vec<Box<dyn Plugin<P>>>,
    crypto: AuthrCryptoConfig,
}

impl<P> Default for Authr<P>
where
    P: Send + Sync + 'static,
{
    fn default() -> Self {
        Self {
            config: None,
            rate_limit: None,
            pool: None,
            plugins: Vec::new(),
            crypto: AuthrCryptoConfig::default(),
        }
    }
}

impl<P> Authr<P>
where
    P: Send + Sync + 'static,
{
    // ----- Construction

    /// Creates a new Authr builder.
    ///
    /// Configuration, a shared store, and plugins can be supplied before
    /// calling [`build`](Self::build). Unspecified optional settings use
    /// their defaults.
    pub fn new() -> Self {
        Self::default()
    }

    // ----- Configuration

    /// Sets the global Authr configuration.
    ///
    /// The configuration is validated during [`build`](Self::build).
    #[must_use]
    pub fn config(mut self, config: AuthrConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Sets the shared store used by Authr and its plugins.
    ///
    /// The supplied connection pool is shared through an `Arc` and wrapped
    /// in [`AuthrStore`] during initialization.
    #[must_use]
    pub fn store(mut self, pool: Arc<P>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Registers a plugin to be initialized when Authr is built.
    ///
    /// Plugins are initialized in registration order. Each plugin must have
    /// a unique identifier.
    #[must_use]
    pub fn plugin(mut self, plugin: impl Plugin<P> + 'static) -> Self {
        self.plugins.push(Box::new(plugin));
        self
    }

    /// Sets the rate-limiting configuration.
    ///
    /// When omitted, [`RateLimitConfig::default`] is used.
    #[must_use]
    pub fn rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.rate_limit = Some(config);
        self
    }

    // ----- Cryptography

    /// Configures custom cryptographic operations.
    ///
    /// The supplied [`AuthrCryptoConfig`] allows individual cryptographic
    /// operation pairs to be customized. Each pair must provide both
    /// operations, while omitted pairs retain their default implementations.
    ///
    /// The configuration is applied to the shared [`AuthrCrypto`] provider
    /// during [`build`](Self::build).
    #[must_use]
    pub fn crypto(mut self, crypto: AuthrCryptoConfig) -> Self {
        self.crypto = crypto;
        self
    }

    // ----- Build

    /// Validates the configuration, initializes shared resources and plugins,
    /// and constructs the Uniroute router.
    ///
    /// # Initialization
    ///
    /// The build process:
    ///
    /// 1. Validates the application and rate-limit configuration.
    /// 2. Initializes the shared store and cryptographic provider.
    /// 3. Registers the schemas contributed by each plugin.
    /// 4. Constructs the router and registers the core middleware.
    /// 5. Initializes each plugin.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthrError`] if the configuration or required resources
    /// are invalid or missing, plugin identifiers are duplicated, or plugin
    /// registration or initialization fails.
    pub async fn build(self) -> Result<Router, AuthrError> {
        // ----- Validate Configuration
        let config = self
            .config
            .ok_or(AuthrError::MissingResource("global configuration"))?;
        config.validate()?;

        let rate_limit = self.rate_limit.unwrap_or_default();
        rate_limit.validate()?;

        // ----- Initialize Store
        let pool = self
            .pool
            .ok_or(AuthrError::MissingResource("shared database"))?;

        let crypto = AuthrCrypto::from_secret(&config.secret).with_config(self.crypto);
        let store = AuthrStore::with_crypto(pool, crypto);

        // ----- Validate Plugins
        let mut identifiers = HashSet::new();

        for plugin in &self.plugins {
            let identifier = plugin.identifier();

            if !identifiers.insert(identifier) {
                return Err(AuthrError::DuplicatePlugin(identifier));
            }
        }

        // ----- Register Schemas
        // Every plugin contributes before any plugin initializes, so
        // initialization always sees the complete schema.
        for plugin in &self.plugins {
            store
                .update_schema(|schema| plugin.register_schema(schema))
                .map_err(|source| AuthrError::SchemaRegistration {
                    plugin: plugin.identifier(),
                    source,
                })?;
        }

        // ----- Create Router
        let app_name = config.app_name.clone();
        let mut router = Router::new()
            .app_data(RateLimiter::new(rate_limit, config.base_path.clone()))
            .app_data(config.clone())
            .app_data(store.clone())
            .openapi_config(OpenApiConfig {
                title: app_name,
                ..OpenApiConfig::default()
            })
            .middleware(middleware::csrf_protection)
            .middleware(middleware::rate_limit)
            .middleware(middleware::request_origin)
            .on_error(|error, _request| async move {
                match error {
                    UnirouteError::Extractor(_) => HttpResponse::BadRequest()
                        .json(&serde_json::json!({"error": "Invalid request"})),
                    error => {
                        tracing::error!(%error, "Uniroute request processing failed");
                        HttpResponse::InternalServerError().finish()
                    }
                }
            });

        // ----- Initialize Plugins
        for plugin in &self.plugins {
            let context = PluginContext {
                config: &config,
                store: &store,
                router: &mut router,
            };

            plugin.initialize(context).await.map_err(|source| {
                AuthrError::PluginInitialization {
                    plugin: plugin.identifier(),
                    source,
                }
            })?;
        }

        Ok(router)
    }
}
