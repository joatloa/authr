//! Error type returned while building and initializing Authr.
//!
//! [`AuthrError`] covers configuration validation, missing required resources,
//! duplicate plugin identifiers, schema registration failures, and plugin
//! initialization failures. Plugin errors are preserved as the error source.

use thiserror::Error;

use crate::store::SchemaError;

/// Errors returned while configuring or initializing Authr.
///
/// These errors cover invalid configuration, missing application resources,
/// duplicate plugin registrations, schema registration failures and plugin
/// initialization failures.
#[derive(Debug, Error)]
pub enum AuthrError {
    /// The global Authr configuration is invalid.
    ///
    /// The contained message describes the configuration problem.
    #[error("Invalid global Authr configuration: {0}")]
    InvalidConfiguration(&'static str),

    /// A required application resource was not supplied.
    ///
    /// This is typically returned when building Authr without a global
    /// configuration or shared database pool.
    #[error("A required application resource is missing: {0}")]
    MissingResource(&'static str),

    /// Two or more registered plugins use the same identifier.
    ///
    /// Plugin identifiers must be unique within an Authr instance.
    #[error("Duplicate plugin identifier: {0}")]
    DuplicatePlugin(&'static str),

    /// A plugin failed to register its database schema.
    ///
    /// The source error contains the underlying schema registration failure.
    #[error("Plugin '{plugin}' failed to register its database schema")]
    SchemaRegistration {
        /// Identifier of the plugin whose schema registration failed.
        plugin: &'static str,

        /// Underlying schema registration error.
        #[source]
        source: SchemaError,
    },

    /// A plugin failed during initialization.
    ///
    /// Initialization may include registering routes, running migrations
    /// or setting up plugin-specific resources.
    #[error("Plugin '{plugin}' failed to initialize")]
    PluginInitialization {
        /// Identifier of the plugin whose initialization failed.
        plugin: &'static str,

        /// Underlying initialization error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}
