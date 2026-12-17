use std::collections::{HashMap, HashSet};

use chrono::Duration;

use crate::AuthrError;

/// One custom rate-limit rule.
///
/// A rule counts accepted requests for a client IP and normalized route within
/// an inactivity window. See [`RateLimitConfig::custom_rules`] for how rules
/// are matched against request paths.
#[derive(Debug, Clone)]
pub struct RateLimitRule {
    /// Rate-limit window.
    ///
    /// Must be positive; validated by [`RateLimitConfig::validate`].
    pub window: Duration,

    /// Maximum number of accepted requests allowed within the window.
    ///
    /// Must be greater than zero; validated by [`RateLimitConfig::validate`].
    pub max: u32,
}

/// Configuration for the built-in in-memory rate limiter.
///
/// Defaults to enabled with a 10-second window of 100 requests and no custom
/// rules. The [`RateLimiter`](crate::middleware::RateLimiter) applies these
/// defaults to paths that do not match a built-in or custom rule, and custom
/// rules override both the defaults and built-in rules.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Whether rate limiting is enabled.
    ///
    /// When `false`, the middleware bypasses all checks. Custom rules are
    /// still validated by [`validate`](Self::validate).
    pub enabled: bool,

    /// Default rate-limit window.
    ///
    /// Ignored for requests matched by a built-in or custom rule. Must be
    /// positive when `enabled` is `true`.
    pub window: Duration,

    /// Default maximum number of requests allowed in the window.
    ///
    /// Must be greater than zero when `enabled` is `true`.
    pub max: u32,

    /// Custom rate limits keyed by request path.
    ///
    /// Paths are relative to the configured authentication base path.
    /// For example, `/sign-in/email`. Each key is normalized by ensuring a
    /// leading `/` and trimming trailing slashes, and matches either that
    /// exact path or any subpath beneath it. When several custom patterns
    /// match, the longest normalized pattern wins; a matching custom rule
    /// takes precedence over built-in rules.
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
    /// Returns the default configuration with rate limiting disabled.
    ///
    /// The default window, maximum, and empty custom-rule map are retained;
    /// only `enabled` is set to `false`.
    pub fn disabled() -> Self {
        let mut cfg = Self::default();
        cfg.enabled = false;
        cfg
    }

    /// Validates the rate-limit configuration.
    ///
    /// When `enabled` is `true`, the default `window` must be positive and
    /// `max` must be greater than zero. Regardless of `enabled`, every custom
    /// rule path must be an absolute path beginning with `/` without `?`,
    /// `#`, or `//`; paths must remain unique after trimming trailing slashes
    /// (and may not normalize to an empty path); and each custom rule must
    /// have a positive `window` and a `max` greater than zero.
    ///
    /// # Errors
    ///
    /// Returns [`AuthrError::InvalidConfiguration`] with a static description
    /// of the first invalid setting.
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
