use std::{error::Error, sync::Arc};

use actix_web::{App, HttpServer, web};
use chrono::Duration;
use tracing_subscriber::EnvFilter;
use uniroute::adapters::actix_adapter;

use authr::{
    Authr,
    core::config::{AuthrConfig, RateLimitConfig},
    plugins::{
        auth::{
            AuthPlugin, AuthPluginConfig,
            config::{EmailChangeConfig, EmailVerificationConfig, PasswordResetConfig},
        },
        common::create_pool,
    },
};

mod email_sender;
pub use email_sender::ConsoleEmailSender;

// -------------------- Native Actix Endpoint --------------------

async fn health() -> &'static str {
    "OK"
}

// -------------------- Application --------------------

#[actix_web::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // ----- Logging
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("debug")),
        )
        .init();

    // ----- Database
    let pool = create_pool("sqlite::memory:").await?;

    tracing::info!("Connected to in-memory SQLite");

    // ----- Initialize Authr
    let router = Authr::new()
        .config(AuthrConfig {
            app_name: "Authr Actix Example".into(),

            base_url: ["http://localhost:8080", "http://127.0.0.1:8080"]
                .into_iter()
                .collect(),
            base_path: "/api/auth".into(),

            secret: "development-secret-change-this-before-production".into(),

            rate_limit: RateLimitConfig::default(),

            trusted_origins: ["http://localhost:3000", "http://127.0.0.1:3000"]
                .into_iter()
                .collect(),
        })
        .database(Arc::new(pool))
        .plugin(AuthPlugin::new({
            let email_sender = Arc::new(ConsoleEmailSender);

            // ----- Authentication Configuration
            let mut plugin_config = AuthPluginConfig::default();

            // Email and password authentication.
            plugin_config
                .authentication
                .email_and_password
                .require_email_verification = true;

            // Email verification.
            plugin_config.authentication.email_verification = EmailVerificationConfig {
                enabled: true,
                send_on_sign_up: true,
                send_on_sign_in: false,
                auto_sign_in: true,
                expires_in: Duration::hours(24),
                sender: Some(email_sender.clone()),
            };

            // Password reset.
            plugin_config.authentication.password_reset = PasswordResetConfig {
                enabled: true,
                expires_in: Duration::hours(1),
                revoke_sessions: true,
                sender: Some(email_sender.clone()),
            };

            // Email changes.
            plugin_config.authentication.email_change = EmailChangeConfig {
                enabled: true,
                update_without_verification: false,
                sender: Some(email_sender.clone()),
            };

            // Account deletion.
            plugin_config.security.delete_user.enabled = true;
            plugin_config.security.delete_user.sender = Some(email_sender.clone());
            plugin_config.security.delete_user.token_expires_in = Duration::days(1);

            plugin_config
        }))
        .build()
        .await?;

    tracing::info!("Authr initialized");

    // ----- Actix Server
    let router = web::Data::new(router);

    HttpServer::new(move || {
        App::new()
            .route("/health", web::get().to(health))
            .app_data(router.clone())
            .default_service(web::route().to(actix_adapter::handler))
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await?;

    Ok(())
}
