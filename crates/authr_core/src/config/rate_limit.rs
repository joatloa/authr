use std::collections::HashMap;

use chrono::Duration;

#[derive(Debug, Clone)]
pub struct RateLimitRule {
    /// Rate-limit window.
    pub window: Duration,

    /// Maximum number of requests allowed in the window.
    pub max: u32,
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Whether rate limiting is enabled.
    pub enabled: bool,

    /// Default rate-limit window.
    pub window: Duration,

    /// Default maximum number of requests allowed in the window.
    pub max: u32,

    /// Custom rate limits keyed by request path.
    ///
    /// Paths are relative to the configured authentication base path.
    /// For example, `/sign-in/email`.
    pub custom_rules: HashMap<String, RateLimitRule>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window: Duration::seconds(10),
            max: 100,
            custom_rules: HashMap::new(),
        }
    }
}

impl RateLimitConfig {
    pub fn disabled() -> Self {
        let mut cfg = Self::default();
        cfg.enabled = false;
        cfg
    }
}
