use std::error::Error;

use async_trait::async_trait;

use authr_core::{
    Plugin, PluginContext,
    pool::{AuthrDatabaseSchema, SchemaError},
};

use crate::{
    auth::{
        AuthPluginConfig, AuthPluginContext,
        database::{migrations::run_pending_migrations, register_auth_schema, schema::AuthColumns},
        handlers::auth_endpoints,
    },
    common::SqlxPool,
};

pub struct AuthPlugin {
    config: AuthPluginConfig,
}

impl AuthPlugin {
    pub fn new(config: AuthPluginConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Plugin<SqlxPool> for AuthPlugin {
    fn identifier(&self) -> &'static str {
        "auth"
    }

    fn register_schema(&self, schema: &mut AuthrDatabaseSchema) -> Result<(), SchemaError> {
        register_auth_schema(schema)
    }

    async fn initialize(
        &self,
        context: PluginContext<'_, SqlxPool>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        // ----- Setup Database
        run_pending_migrations(context.database.pool()).await?;

        // ----- Register Resolved Schema
        let columns = AuthColumns::load(context.database)?;
        context.database.insert_extension(columns);

        // ---- Add middleware
        let mut updated_router = std::mem::take(context.router);

        // ---- Add routes
        updated_router = updated_router
            .endpoints(auth_endpoints::<SqlxPool>(&context.config.base_path))
            .map_err(|error| -> Box<dyn Error + Send + Sync> { Box::new(error) })?;

        // ----- Add Plugin Context
        let plugin_ctx = AuthPluginContext::new(self.config.clone()).await.map_err(
            |error| -> Box<dyn Error + Send + Sync> { Box::new(std::io::Error::other(error)) },
        )?;

        *context.router = updated_router.app_data(plugin_ctx);

        Ok(())
    }
}
