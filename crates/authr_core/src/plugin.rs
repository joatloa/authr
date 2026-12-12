use std::error::Error;

use async_trait::async_trait;
use uniroute::Router;

use crate::{config::AuthrConfig, database::AuthrDatabase};

/// Shared resources available to a plugin during initialization.
pub struct PluginContext<'a, P>
where
    P: Send + Sync + 'static,
{
    pub config: &'a AuthrConfig,
    pub database: &'a AuthrDatabase<P>,
    pub router: &'a mut Router,
}

/// Core plugin contract.
#[async_trait]
pub trait Plugin<P>: Send + Sync
where
    P: Send + Sync + 'static,
{
    /// Returns the unique plugin identifier.
    fn identifier(&self) -> &'static str;

    /// Initializes the plugin and registers its resources.
    async fn initialize(
        &self,
        context: PluginContext<'_, P>,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}
