use std::{error::Error, sync::Arc};

use authr_core::{
    Authr,
    config::{AuthrConfig, RateLimitConfig, TrustedOrigins},
};
use authr_plugins::{
    auth::{AuthPlugin, AuthPluginConfig},
    common::SqlxPool,
};
use uniroute::Router;

use crate::common::{APP_NAME, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, SECRET};

pub struct AuthrTestBuilder {
    authr: Authr<SqlxPool>,
    auth_plugin_config: AuthPluginConfig,
}

impl AuthrTestBuilder {
    /// Creates an Authr test builder with the provided database pool.
    pub fn new(pool: Arc<SqlxPool>) -> Self {
        let config = AuthrConfig {
            app_name: APP_NAME.to_owned(),
            base_url: BACKEND_ORIGIN.into(),
            base_path: BASE_PATH.to_owned(),
            secret: SECRET.to_owned(),
            trusted_origins: TrustedOrigins::new([FRONTEND_ORIGIN]),
        };

        let authr = Authr::new()
            .rate_limit(RateLimitConfig::disabled())
            .config(config)
            .database(pool);

        Self {
            authr,
            auth_plugin_config: AuthPluginConfig::default(),
        }
    }

    /// Configures the Authr configuration.
    pub fn with(pool: Arc<SqlxPool>, cfg: impl FnOnce(&mut AuthrConfig)) -> Self {
        let mut config = AuthrConfig {
            app_name: APP_NAME.to_owned(),
            base_url: BACKEND_ORIGIN.into(),
            base_path: BASE_PATH.to_owned(),
            secret: SECRET.to_owned(),
            trusted_origins: TrustedOrigins::new([FRONTEND_ORIGIN]),
        };

        cfg(&mut config);

        let authr = Authr::new()
            .rate_limit(RateLimitConfig::disabled())
            .config(config)
            .database(pool);

        Self {
            authr,
            auth_plugin_config: AuthPluginConfig::default(),
        }
    }

    /// Configures the authentication plugin.
    pub fn auth_plugin_with(mut self, cfg_fn: impl FnOnce(&mut AuthPluginConfig)) -> Self {
        cfg_fn(&mut self.auth_plugin_config);

        self.authr = self
            .authr
            .plugin(AuthPlugin::new(self.auth_plugin_config.clone()));

        self
    }

    /// Registers the authentication plugin and returns the configured Authr instance.
    pub fn auth_plugin(mut self) -> Self {
        self.authr = self
            .authr
            .plugin(AuthPlugin::new(self.auth_plugin_config.clone()));

        self
    }

    /// Applies a configuration function to the underlying Authr builder.
    ///
    /// This can be used to configure cryptographic pairs before build.
    pub fn configure_authr(
        mut self,
        configure: impl FnOnce(Authr<SqlxPool>) -> Authr<SqlxPool>,
    ) -> Self {
        self.authr = configure(self.authr);
        self
    }

    /// Builds the Authr router.
    pub async fn build(self) -> Result<Router, Box<dyn Error + Send + Sync>> {
        Ok(self.authr.build().await?)
    }
}
