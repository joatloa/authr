use std::{collections::HashSet, sync::Arc};

use uniroute::{HttpResponse, OpenApiConfig, Router, UnirouteError};

use crate::{
    GlobalContext,
    config::AuthrConfig,
    crypto::create_argon,
    database::AuthrDatabase,
    error::AuthrError,
    middleware::{self, RateLimiter},
    plugin::{Plugin, PluginContext},
};

pub struct Authr<P>
where
    P: Send + Sync + 'static,
{
    config: Option<AuthrConfig>,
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
            pool: None,
            plugins: Vec::new(),
        }
    }
}

impl<P> Authr<P>
where
    P: Send + Sync + 'static,
{
    pub fn new() -> Self {
        Self::default()
    }

    // ----- Setters
    pub fn config(mut self, config: AuthrConfig) -> Self {
        self.config = Some(config);
        self
    }
    pub fn database(mut self, pool: Arc<P>) -> Self {
        self.pool = Some(pool);
        self
    }
    pub fn plugin(mut self, plugin: impl Plugin<P> + 'static) -> Self {
        self.plugins.push(Box::new(plugin));
        self
    }

    // ----- Build
    pub async fn build(self) -> Result<Router, AuthrError> {
        // ----- Validate Configuration
        let config = self
            .config
            .ok_or(AuthrError::MissingResource("global configuration"))?;

        config.validate()?;

        // ----- Initialize Database
        let pool = self
            .pool
            .ok_or(AuthrError::MissingResource("shared database"))?;

        let database = AuthrDatabase::new(pool, &config.secret);

        // ----- Validate Plugins
        let mut identifiers = HashSet::new();

        for plugin in &self.plugins {
            let identifier = plugin.identifier();

            if !identifiers.insert(identifier) {
                return Err(AuthrError::DuplicatePlugin(identifier));
            }
        }

        // ----- Create Router
        let mut router = Router::new()
            .app_data(RateLimiter::new(
                config.rate_limit.clone(),
                config.base_path.clone(),
            ))
            .openapi_config(OpenApiConfig {
                title: config.app_name.clone(),
                ..OpenApiConfig::default()
            })
            .middleware(middleware::csrf_protection::<P>)
            .middleware(middleware::rate_limit)
            .middleware(middleware::request_origin::<P>)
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

        // ----- Attach Context
        let router = router.app_data(GlobalContext {
            argon: create_argon(),
            config,
            database,
        });

        Ok(router)
    }
}
