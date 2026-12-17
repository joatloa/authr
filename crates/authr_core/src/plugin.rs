//! Plugin contract and initialization context.
//!
//! A [`Plugin`] is the extension point for adding endpoints, middleware,
//! database schema metadata, migrations, and runtime services to an
//! [`Authr`](crate::Authr) router. Plugins are registered on the builder and
//! receive either the shared schema during [`Plugin::register_schema`] or a
//! [`PluginContext`] during [`Plugin::initialize`].

use std::error::Error;

use async_trait::async_trait;
use uniroute::Router;

use crate::{
    config::AuthrConfig,
    pool::{AuthrDatabaseSchema, AuthrPool, SchemaError},
};

/// Shared resources available to a plugin during initialization.
///
/// Plugins can use these resources to run migrations, register endpoints,
/// configure middleware and initialize plugin-specific services.
pub struct PluginContext<'a, P>
where
    P: Send + Sync + 'static,
{
    /// Global Authr configuration.
    pub config: &'a AuthrConfig,

    /// Shared database pool, cryptographic provider, schema registry
    /// and plugin extensions.
    pub database: &'a AuthrPool<P>,

    /// Application router to which the plugin can register endpoints
    /// and middleware.
    pub router: &'a mut Router,
}

/// Contract implemented by Authr plugins.
///
/// Plugins extend Authr with additional functionality, such as
/// authentication providers, account management features and integrations.
#[async_trait]
pub trait Plugin<P>: Send + Sync
where
    P: Send + Sync + 'static,
{
    /// Returns the unique identifier of this plugin.
    ///
    /// Identifiers are used to distinguish plugins during registration and
    /// initialization. They must be unique within an Authr instance.
    fn identifier(&self) -> &'static str;

    /// Contributes this plugin's entities and fields to the shared schema.
    ///
    /// Authr calls this method for every registered plugin, in registration
    /// order, before calling [`initialize`](Self::initialize) on any plugin.
    ///
    /// This allows plugins to extend entities registered by other plugins.
    /// A plugin that extends another plugin's entity must therefore be
    /// registered after the plugin that provides that entity.
    ///
    /// Schema registration only describes the expected database structure.
    /// Do not run migrations or perform database operations in this method.
    /// Migrations remain the responsibility of each plugin during
    /// initialization.
    ///
    /// If this method returns an error, the changes made by this plugin
    /// are discarded and Authr initialization fails.
    ///
    /// The default implementation does not contribute any schema.
    fn register_schema(&self, _schema: &mut AuthrDatabaseSchema) -> Result<(), SchemaError> {
        Ok(())
    }

    /// Initializes the plugin and registers its runtime resources.
    ///
    /// Authr calls this method after every registered plugin has completed
    /// schema registration. Plugins are initialized in registration order.
    ///
    /// This is the appropriate phase for running plugin-owned migrations,
    /// registering endpoints and middleware, and initializing external
    /// resources.
    ///
    /// Returning an error aborts Authr initialization.
    async fn initialize(
        &self,
        context: PluginContext<'_, P>,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}
