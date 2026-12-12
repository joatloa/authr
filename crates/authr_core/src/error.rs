use thiserror::Error;

/// Errors returned while configuring or initializing Authr.
#[derive(Debug, Error)]
pub enum AuthrError {
    #[error("Invalid global Authr configuration: {0}")]
    InvalidConfiguration(&'static str),

    #[error("A required application resource is missing: {0}")]
    MissingResource(&'static str),

    #[error("Duplicate plugin identifier: {0}")]
    DuplicatePlugin(&'static str),

    #[error("Plugin '{plugin}' failed to initialize")]
    PluginInitialization {
        plugin: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}
