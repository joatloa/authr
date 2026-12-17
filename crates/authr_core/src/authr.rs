//! Builder and initialization pipeline for an Authr router.
//!
//! [`Authr`] is a typestate-free builder: configuration, the shared pool,
//! plugins, and rate-limit settings can be supplied in any order before
//! [`Authr::build`] consumes the builder. The build step validates inputs,
//! exposes shared values to plugins, registers the core security middleware,
//! and returns a configured Uniroute router.

use std::{collections::HashSet, sync::Arc};

use uniroute::{HttpResponse, OpenApiConfig, Router, UnirouteError};

use crate::{
    config::{AuthrConfig, RateLimitConfig},
    crypto::{AuthrCrypto, AuthrCryptoConfig},
    error::AuthrError,
    middleware::{self, RateLimiter},
    plugin::{Plugin, PluginContext},
    pool::AuthrPool,
};

/// Builder for configuring and initializing an Authr instance.
///
/// `Authr` combines the global configuration, shared database connection pool,
/// rate-limiting configuration, cryptographic overrides, and plugins into a
/// Uniroute router.
///
/// All builder methods take and return `self`, and nothing is validated until
/// [`build`](Self::build) is called. A completed build consumes the builder,
/// registers application data and middleware on a new [`Router`], and runs
/// every plugin's initialization hook. The router is returned to the caller;
/// `authr_core` never binds a listener or starts a server.
///
/// The generic parameter `P` is the application's connection-pool type. This
/// crate does not impose a database-driver trait on `P`; it is stored inside
/// [`AuthrPool`] and passed to plugins, which decide what bounds and
/// operations they require.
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
    /// The builder starts without configuration, a shared pool, rate-limit
    /// settings, cryptographic overrides, or plugins. Configuration and a
    /// shared database pool must be supplied before calling
    /// [`build`](Self::build); omitted cryptographic pairs use Authr's default
    /// implementations.
    pub fn new() -> Self {
        Self::default()
    }

    // ----- Configuration

    /// Sets the global Authr configuration.
    ///
    /// Calling this method again replaces the previously supplied
    /// configuration. The configuration is validated during
    /// [`build`](Self::build). If no configuration is supplied, `build`
    /// returns [`AuthrError::MissingResource`] with `"global configuration"`.
    #[must_use]
    pub fn config(mut self, config: AuthrConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Sets the shared database connection pool.
    ///
    /// Authr and its plugins share ownership of the supplied pool through
    /// an `Arc`. The pool is wrapped in [`AuthrPool`] during initialization,
    /// with default cryptographic operations derived from the configured global
    /// secret.
    ///
    /// Calling this method again replaces the previously supplied pool. If no
    /// pool is supplied, [`build`](Self::build) returns
    /// [`AuthrError::MissingResource`] with `"shared database"`.
    #[must_use]
    pub fn database(mut self, pool: Arc<P>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Registers a plugin to be initialized when Authr is built.
    ///
    /// Plugins are initialized in registration order. Their schemas are
    /// registered before any plugin is initialized, also in registration
    /// order, so a plugin that extends another entity must be registered after
    /// the plugin that provides that entity.
    ///
    /// Plugin identifiers must be unique within one Authr instance; a
    /// duplicate is reported by [`build`](Self::build) as
    /// [`AuthrError::DuplicatePlugin`]. The boxed plugin is retained by the
    /// builder until `build` runs.
    #[must_use]
    pub fn plugin(mut self, plugin: impl Plugin<P> + 'static) -> Self {
        self.plugins.push(Box::new(plugin));
        self
    }

    /// Sets the rate-limiting configuration.
    ///
    /// When omitted, [`RateLimitConfig::default`] is used. Calling this method
    /// again replaces the previously supplied configuration. The supplied
    /// configuration is validated during [`build`](Self::build).
    #[must_use]
    pub fn rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.rate_limit = Some(config);
        self
    }

    // ----- Cryptography

    /// Sets the custom cryptographic operation pairs for this builder.
    ///
    /// The supplied [`AuthrCryptoConfig`] groups four independent, optional
    /// atomic pairs: password hashing/verification, session-token
    /// hashing/verification, verification-identifier hashing/verification,
    /// and encryption/decryption. Any pair omitted from the configuration
    /// keeps its built-in implementation, and the configured pairs are
    /// applied to the shared [`AuthrCrypto`] provider during
    /// [`build`](Self::build).
    ///
    /// Calling this method again replaces the previously supplied
    /// configuration. Both halves of every pair are required arguments, so
    /// incomplete pairs cannot be constructed.
    ///
    /// ```compile_fail
    /// use authr_core::{
    ///     Authr,
    ///     crypto::{AuthrCryptoConfig, AuthrCryptoError},
    /// };
    ///
    /// // Missing the paired verifier: pairs cannot be configured partially.
    /// let _ = Authr::<()>::new().crypto(
    ///     AuthrCryptoConfig::new().password(
    ///         |password: String| async move {
    ///             Ok::<_, AuthrCryptoError>(format!("custom:{password}"))
    ///         },
    ///     ),
    /// );
    /// ```
    ///
    /// ```no_run
    /// use authr_core::{
    ///     Authr,
    ///     crypto::{AuthrCryptoConfig, AuthrCryptoError},
    /// };
    ///
    /// let builder = Authr::<()>::new().crypto(
    ///     AuthrCryptoConfig::new()
    ///         .password(
    ///             |password: String| async move {
    ///                 Ok::<_, AuthrCryptoError>(format!("custom-password:{password}"))
    ///             },
    ///             |password: String, hash: String| async move {
    ///                 Ok(hash == format!("custom-password:{password}"))
    ///             },
    ///         )
    ///         .session_token(
    ///             |token| Ok(format!("custom-session:{token}")),
    ///             |token, hash| Ok(hash == format!("custom-session:{token}")),
    ///         )
    ///         .verification_identifier(
    ///             |identifier| Ok(format!("custom-identifier:{identifier}")),
    ///             |identifier, hash| Ok(hash == format!("custom-identifier:{identifier}")),
    ///         )
    ///         .encryption(
    ///             |plaintext| Ok(format!("enc:v1:{plaintext}")),
    ///             |encrypted| {
    ///                 encrypted
    ///                     .strip_prefix("enc:v1:")
    ///                     .map(str::to_owned)
    ///                     .ok_or(AuthrCryptoError::InvalidCiphertext)
    ///             },
    ///         ),
    /// );
    /// ```
    #[must_use]
    pub fn crypto(mut self, crypto: AuthrCryptoConfig) -> Self {
        self.crypto = crypto;
        self
    }

    // ----- Build

    /// Validates the configuration, initializes shared resources and plugins,
    /// and constructs the Uniroute router.
    ///
    /// # Initialization Sequence
    ///
    /// 1. Require and validate [`AuthrConfig`]. The optional
    ///    [`RateLimitConfig`] defaults to [`RateLimitConfig::default`] and is
    ///    validated next.
    /// 2. Require the shared pool and wrap it in [`AuthrPool`], deriving the
    ///    default cryptographic operations from `config.secret` and applying
    ///    any configured cryptographic pairs.
    /// 3. Check that every registered plugin has a unique identifier.
    /// 4. Call [`Plugin::register_schema`] for each plugin in registration
    ///    order. Each call receives a copy of the shared schema; its changes
    ///    are committed only if the plugin succeeds.
    /// 5. Construct the router with application data (the [`RateLimiter`],
    ///    [`AuthrConfig`], and [`AuthrPool`]), the OpenAPI
    ///    title set to `config.app_name`, the built-in middleware
    ///    ([`csrf_protection`](crate::middleware::csrf_protection),
    ///    [`rate_limit`](crate::middleware::rate_limit()),
    ///    [`request_origin`](crate::middleware::request_origin)), and an error
    ///    hook. Extractor errors become `400 Bad Request` responses with
    ///    `{"error":"Invalid request"}`; other Uniroute pipeline errors are
    ///    logged and become an empty `500 Internal Server Error` response.
    /// 6. Call [`Plugin::initialize`] for each plugin in registration order
    ///    with access to the configuration, the shared database wrapper, and
    ///    the mutable router.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthrError`] when:
    ///
    /// - the global configuration or rate-limit configuration is invalid
    ///   ([`AuthrError::InvalidConfiguration`]);
    /// - the configuration or pool was not supplied
    ///   ([`AuthrError::MissingResource`]);
    /// - two plugins report the same identifier
    ///   ([`AuthrError::DuplicatePlugin`]);
    /// - a plugin's schema registration fails
    ///   ([`AuthrError::SchemaRegistration`]); or
    /// - a plugin's initialization fails
    ///   ([`AuthrError::PluginInitialization`]).
    ///
    /// A failure during initialization returns only the error; the partially
    /// built router is dropped. Migrations or other external side effects
    /// already performed by earlier plugins are not rolled back.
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

        let crypto = AuthrCrypto::from_secret(&config.secret).with_config(self.crypto);
        let database = AuthrPool::with_crypto(pool, crypto);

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
