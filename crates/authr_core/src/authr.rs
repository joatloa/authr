use std::{collections::HashSet, sync::Arc};

use uniroute::{HttpResponse, OpenApiConfig, Router, UnirouteError};

use crate::{
    config::{AuthrConfig, RateLimitConfig},
    crypto::create_argon2,
    error::AuthrError,
    middleware::{self, RateLimiter},
    plugin::{Plugin, PluginContext},
    pool::AuthrPool,
};

/// Builder for configuring and initializing an Authr instance.
///
/// `Authr` combines the global configuration, shared database connection pool,
/// rate-limiting configuration and authentication plugins into a UniRoute
/// router.
///
/// Plugins contribute their database schema before initialization.
pub struct Authr<P>
where
    P: Send + Sync + 'static,
{
    config: Option<AuthrConfig>,
    rate_limit: Option<RateLimitConfig>,
    pool: Option<Arc<P>>,
    plugins: Vec<Box<dyn Plugin<P>>>,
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
    /// Configuration and a shared database pool must be supplied before
    /// calling [`build`](Self::build).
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

    /// Sets the shared database connection pool.
    ///
    /// Authr and its plugins share ownership of the supplied pool through
    /// an `Arc`. The pool is wrapped in [`AuthrPool`] during initialization.
    #[must_use]
    pub fn database(mut self, pool: Arc<P>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Registers a plugin to be initialized when Authr is built.
    ///
    /// Plugins are initialized in registration order. Their schemas are
    /// registered before any plugin is initialized.
    #[must_use]
    pub fn plugin(mut self, plugin: impl Plugin<P> + 'static) -> Self {
        self.plugins.push(Box::new(plugin));
        self
    }

    /// Sets the rate-limiting configuration.
    ///
    /// When omitted, [`RateLimitConfig::default`] is used. The supplied
    /// configuration is validated during [`build`](Self::build).
    #[must_use]
    pub fn rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.rate_limit = Some(config);
        self
    }

    // ----- Build

    /// Validates the configuration, initializes shared resources and plugins,
    /// and constructs the UniRoute router.
    ///
    /// Returns an error if required resources are missing, configuration is
    /// invalid, plugin identifiers conflict, or plugin initialization fails.
    pub async fn build(self) -> Result<Router, AuthrError> {
        // ----- Validate Configuration
        let config = self
            .config
            .ok_or(AuthrError::MissingResource("global configuration"))?;
        config.validate()?;

        let rate_limit = self.rate_limit.unwrap_or_default();
        rate_limit.validate()?;

        // ----- Initialize Database
        let pool = self
            .pool
            .ok_or(AuthrError::MissingResource("shared database"))?;

        let database = AuthrPool::new(pool, &config.secret);

        // ----- Validate Plugins
        let mut identifiers = HashSet::new();

        for plugin in &self.plugins {
            let identifier = plugin.identifier();

            if !identifiers.insert(identifier) {
                return Err(AuthrError::DuplicatePlugin(identifier));
            }
        }

        // ----- Register Schemas
        // Every plugin contributes before any plugin initializes (and runs
        // migrations), so initialization always sees the complete schema.
        for plugin in &self.plugins {
            database
                .update_schema(|schema| plugin.register_schema(schema))
                .map_err(|source| AuthrError::SchemaRegistration {
                    plugin: plugin.identifier(),
                    source,
                })?;
        }

        // ----- Create Router
        let app_name = config.app_name.clone();
        let mut router = Router::new()
            .app_data(RateLimiter::new(rate_limit, config.base_path.clone())) // RateLimiter
            .app_data(create_argon2()) // Argon<'static>
            .app_data(config.clone()) // AuthrConfig
            .app_data(database.clone()) // AuthrPool<P>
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
                database: &database,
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
