//! Authentication plugin implementation for Authr.
//!
//! The plugin registers authentication endpoints and middleware on the shared
//! UniRoute router provided by `authr_core::PluginContext`.

pub mod config;
pub mod context;
pub mod cookies;
pub mod database;
pub mod error;
pub mod handlers;
pub mod middleware;
pub mod plugin;
pub mod types;
pub mod utils;

pub use config::AuthPluginConfig;
pub use context::AuthPluginContext;
pub use plugin::AuthPlugin;
