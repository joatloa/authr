use std::{error::Error, sync::Arc};

use authr_core::{
    Authr,
    config::{AuthrConfig, RateLimitConfig, TrustedOrigins},
};
use authr_plugins::common::{DatabaseOperationsError, SqlxPool};

// -------------------- Constants --------------------

pub const APP_NAME: &str = "Authr Tests";
pub const BASE_PATH: &str = "/api";

pub const BACKEND_ORIGIN: &str = "https://auth.example.com";
pub const FRONTEND_ORIGIN: &str = "https://app.example.com";

pub const TEST_PASSWORD: &str = "password123";
pub const TEST_EMAIL: &str = "user@example.com";
pub const TEST_NAME: &str = "Test User";
pub const TEST_IP_ADRESS: &str = "127.0.0.1";
pub const TEST_USER_AGENT: &str = "Authr Operations Tests";

pub const SECRET: &str = "a-secure-test-secret-with-at-least-32-bytes";

// -------------------- Pool --------------------

/// Creates an isolated in-memory SQLite database.
pub async fn create_pool() -> Result<Arc<SqlxPool>, DatabaseOperationsError> {
    let pool = authr_plugins::common::create_pool("sqlite::memory:").await?;
    Ok(Arc::new(pool))
}

// -------------------- Router --------------------

/// Creates an initialized Authr router using the supplied database pool.
pub async fn create_authr(
    pool: Arc<SqlxPool>,
    cfg: Option<impl FnOnce(&mut AuthrConfig)>,
) -> Result<Authr<SqlxPool>, Box<dyn Error + Send + Sync>> {
    let mut config = AuthrConfig {
        app_name: APP_NAME.to_string(),
        base_url: BACKEND_ORIGIN.into(),
        base_path: "/api".to_string(),
        secret: SECRET.to_string(),
        trusted_origins: TrustedOrigins::new([FRONTEND_ORIGIN]),
    };

    cfg.map(|cfg| cfg(&mut config));

    Ok(Authr::new()
        .rate_limit(RateLimitConfig::disabled())
        .config(config)
        .database(pool))
}
