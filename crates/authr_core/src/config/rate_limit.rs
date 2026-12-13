use std::collections::{HashMap, HashSet};

use chrono::Duration;

use crate::AuthrError;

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

    pub fn validate(&self) -> Result<(), AuthrError> {
        let invalid = |message| AuthrError::InvalidConfiguration(message);

        if self.enabled {
            if self.window <= Duration::zero() {
                return Err(invalid("rate limit window must be positive"));
            }

            if self.max == 0 {
                return Err(invalid("rate limit maximum must be greater than zero"));
            }
        }

        // Custom rate limits
        let mut normalized_paths = HashSet::new();

        for (path, rule) in &self.custom_rules {
            if !path.starts_with('/')
                || path.contains('?')
                || path.contains('#')
                || path.contains("//")
            {
                return Err(invalid(
                    "custom rate-limit paths must be absolute URL paths without query strings or fragments",
                ));
            }

            let normalized_path = path.trim_end_matches('/');

            if normalized_path.is_empty() || !normalized_paths.insert(normalized_path) {
                return Err(invalid(
                    "custom rate-limit paths must be unique after normalization",
                ));
            }

            if rule.window <= Duration::zero() {
                return Err(invalid("custom rate-limit windows must be positive"));
            }

            if rule.max == 0 {
                return Err(invalid(
                    "custom rate-limit maximums must be greater than zero",
                ));
            }
        }

        Ok(())
    }
}
