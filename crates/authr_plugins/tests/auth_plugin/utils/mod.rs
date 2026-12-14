pub mod fixtures;
pub mod integrations;
pub mod log;
pub mod oauth;
pub mod oidc;
pub mod pool;
pub mod requests;

// -------------------- Auth Router --------------------

use authr_core::Authr;
use authr_plugins::{
    auth::{AuthPlugin, AuthPluginConfig},
    common::SqlxPool,
};

pub fn with_auth(
    authr: Authr<SqlxPool>,
    cfg_fn: impl FnOnce(&mut AuthPluginConfig),
) -> Authr<SqlxPool> {
    let mut auth_config = AuthPluginConfig::default();
    cfg_fn(&mut auth_config);

    authr.plugin(AuthPlugin::new(auth_config))
}
