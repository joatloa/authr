//! Middleware and shared in-memory storage for rate limiting requests.
//!
//! [`RateLimiter`] holds the configuration, the normalized base path, and a
//! bounded in-memory map of counters. [`rate_limit`] is the middleware entry
//! point: it reads the limiter from router application data, checks the
//! request, and either calls the next handler or returns
//! `429 Too Many Requests` with a `Retry-After` header.
//!
//! # Buckets and Counting
//!
//! Requests are grouped by the string `"{client_ip}:{normalized_path}"` (or
//! `"no-trusted-ip:{normalized_path}"` when the TCP peer address is
//! unavailable). The request path has its query string removed, leading and
//! trailing slashes normalized, and the configured base path stripped so rules
//! are evaluated relative to it.
//!
//! Each bucket records a count, the time of the last accepted request, and the
//! window length from the rejected/accepted rule. The first request creates a
//! bucket with count 1. Subsequent accepted requests increment the count and
//! update the last-request time while the elapsed time is below the rule
//! window. When elapsed time reaches the window, the next request resets the
//! count to 1. Requests rejected by the limit do not extend the lockout: the
//! retry delay is computed from the last accepted request's window.
//!
//! At most `100_000` buckets are retained. Expired entries are pruned during
//! each check, and when a new bucket is needed at capacity, the bucket with
//! the oldest last-request time is evicted. A mutex serializes the
//! read/decide/write operation.
//!
//! # Rule Selection
//!
//! For a normalized path, the limiter first selects the longest custom rule
//! whose normalized pattern equals the path or is a slash-delimited prefix of
//! it. If no custom rule matches, it applies built-in rules, then the
//! configured defaults:
//!
//! | Path prefix (or exact path) | Limit |
//! | --- | --- |
//! | `/sign-in`, `/sign-up`, `/change-password`, `/change-email` | 3 per 10 seconds |
//! | `/request-password-reset`, `/send-verification-email`, `/forget-password`, `/email-otp/send-verification-otp`, `/email-otp/request-password-reset` | 3 per 60 seconds |
//! | `/verify-email` | 5 per 60 seconds |
//! | `/callback` | 10 per 10 seconds |
//! | everything else | configured default `window` and `max` |
//!
//! Path matching respects slash boundaries, so `/sign-in-extra` does not match
//! the `/sign-in` rule. The client address is taken from the request's TCP
//! peer address; forwarded headers such as `X-Forwarded-For` are not
//! consulted. Counters are process-local and are not shared between instances.
//! If the peer IP is unavailable, all such requests for a path share one
//! fallback bucket and a warning is logged once per process.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use uniroute::{HttpRequest, HttpResponse, Next, Payload, UnirouteError, header::RETRY_AFTER};

use crate::config::RateLimitConfig;

/// Maximum number of rate-limit buckets retained in memory before evicting the
/// least recently used bucket.
const MEMORY_STORE_MAX_ENTRIES: usize = 100_000;
/// Fallback bucket identifier used when no peer IP address is available.
const NO_TRUSTED_IP_KEY: &str = "no-trusted-ip";

/// Ensures the missing-peer-IP warning is logged at most once per process.
static IP_WARNING_LOGGED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy)]
struct ResolvedRateLimitRule {
    window: Duration,
    max: u32,
}

#[derive(Debug, Clone)]
struct RateLimitEntry {
    count: u32,
    last_request: Instant,
    window: Duration,
}

/// Shared in-memory rate limiter.
///
/// One instance is normally registered as Uniroute application data by
/// [`Authr::build`](crate::Authr::build), so every request through that router
/// shares the same counters. The limiter stores a [`RateLimitConfig`], a
/// normalized base path, and a mutex-protected map of bounded buckets.
///
/// The limiter is not internally synchronized for cloning across instances;
/// cloning the router's application data shares the same `RateLimiter` only
/// if the application wraps it appropriately. See the module documentation for
/// bucket semantics, rule precedence, and limitations.
pub struct RateLimiter {
    config: RateLimitConfig,
    base_path: String,
    entries: Mutex<HashMap<String, RateLimitEntry>>,
}

impl RateLimiter {
    /// Creates a rate limiter with the supplied configuration and base path.
    ///
    /// The base path is normalized so request paths can be matched against
    /// configured rules independently of the application's mount point.
    ///
    /// This constructor does not validate the configuration. Prefer calling
    /// [`RateLimitConfig::validate`] first; [`check`](Self::check) validates
    /// the default window and maximum and the selected custom rule's window,
    /// but does not reject every invalid custom rule.
    pub fn new(config: RateLimitConfig, base_path: impl Into<String>) -> Self {
        Self {
            config,
            base_path: normalize_base_path(&base_path.into()),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns whether rate limiting is enabled.
    ///
    /// This simply reports `config.enabled`; [`check`](Self::check) does not
    /// inspect this flag, while the [`rate_limit`] middleware bypasses checks
    /// entirely when it returns `false`.
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    /// Checks and consumes one request from the applicable rate-limit bucket.
    ///
    /// `request_path` is normalized by removing any query string, ensuring a
    /// leading slash, removing trailing slashes, and stripping `base_path`
    /// when it prefixes the path on a slash boundary. `ip` identifies the
    /// client; when it is `None`, requests share the per-path
    /// `"no-trusted-ip"` bucket and a warning is logged once per process.
    ///
    /// Returns `Ok(Some(retry_after_seconds))` when the request exceeds the
    /// applicable limit, or `Ok(None)` when it is allowed and consumed.
    /// `retry_after_seconds` is the remaining window from the last accepted
    /// request rounded up to whole seconds, with a minimum of 1.
    ///
    /// # Errors
    ///
    /// Returns a static error message when the configured default window is
    /// not a positive standard duration, the configured default maximum is
    /// zero (both are checked before rule selection), when a selected custom
    /// rule's window cannot be converted to a standard duration, or when the
    /// internal mutex is poisoned.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::{IpAddr, Ipv4Addr};
    ///
    /// use authr_core::config::RateLimitConfig;
    /// use authr_core::middleware::RateLimiter;
    ///
    /// let limiter = RateLimiter::new(RateLimitConfig::default(), "/api/auth");
    /// let ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ///
    /// // `/sign-in/email` has a built-in limit of 3 requests per 10 seconds.
    /// assert_eq!(limiter.check(ip, "/api/auth/sign-in/email").unwrap(), None);
    /// assert_eq!(limiter.check(ip, "/api/auth/sign-in/email").unwrap(), None);
    /// assert_eq!(limiter.check(ip, "/api/auth/sign-in/email").unwrap(), None);
    /// assert!(limiter.check(ip, "/api/auth/sign-in/email").unwrap().is_some());
    /// ```
    #[tracing::instrument(target = "middleware::rate_limit::check", skip_all, err)]
    pub fn check(
        &self,
        ip: Option<IpAddr>,
        request_path: &str,
    ) -> Result<Option<u64>, &'static str> {
        let path = self.normalize_request_path(request_path);
        let rule = self.rule_for_path(&path)?;

        let ip = match ip {
            Some(ip) => ip.to_string(),
            None => {
                if !IP_WARNING_LOGGED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "Could not determine client IP for rate limiting. \
                         Requests without a peer IP will share a per-route bucket. \
                         Configure trusted-proxy support when running behind a reverse proxy."
                    );
                }

                NO_TRUSTED_IP_KEY.to_owned()
            }
        };

        let key = format!("{ip}:{path}");

        self.consume(&key, rule)
    }

    // -------------------- Rule Resolution --------------------

    /// Resolves the configured custom or built-in rule for a normalized path.
    fn rule_for_path(&self, path: &str) -> Result<ResolvedRateLimitRule, &'static str> {
        // ----- Validate global configuration
        let window = self
            .config
            .window
            .to_std()
            .map_err(|_| "Rate-limit window must be positive")?;

        if window.is_zero() {
            return Err("Rate-limit window must be positive");
        }

        if self.config.max == 0 {
            return Err("Rate-limit maximum must be greater than zero");
        }

        // ----- Custom rules
        let custom_rule = self
            .config
            .custom_rules
            .iter()
            .filter_map(|(pattern, rule)| {
                let pattern = normalize_path(pattern);

                matches_path_or_subpath(path, &pattern).then_some((pattern.len(), rule))
            })
            .max_by_key(|(length, _)| *length);

        if let Some((_, rule)) = custom_rule {
            return Ok(ResolvedRateLimitRule {
                window: rule
                    .window
                    .to_std()
                    .map_err(|_| "Rate-limit window must be positive")?,
                max: rule.max,
            });
        }

        // ----- Built-in rules
        let mut rule = ResolvedRateLimitRule {
            window,
            max: self.config.max,
        };

        // ----- Sensitive authentication endpoints
        if matches_path_or_subpath(path, "/sign-in")
            || matches_path_or_subpath(path, "/sign-up")
            || matches_path_or_subpath(path, "/change-password")
            || matches_path_or_subpath(path, "/change-email")
        {
            rule = ResolvedRateLimitRule {
                window: Duration::from_secs(10),
                max: 3,
            };
        }

        // ----- Email delivery and verification endpoints
        if matches_path_or_subpath(path, "/request-password-reset")
            || matches_path_or_subpath(path, "/send-verification-email")
            || matches_path_or_subpath(path, "/forget-password")
            || matches_path_or_subpath(path, "/email-otp/send-verification-otp")
            || matches_path_or_subpath(path, "/email-otp/request-password-reset")
        {
            rule = ResolvedRateLimitRule {
                window: Duration::from_secs(60),
                max: 3,
            };
        }

        // ----- Email verification attempts
        if matches_path_or_subpath(path, "/verify-email") {
            rule = ResolvedRateLimitRule {
                window: Duration::from_secs(60),
                max: 5,
            };
        }

        // ----- OAuth callbacks
        if matches_path_or_subpath(path, "/callback") {
            rule = ResolvedRateLimitRule {
                window: Duration::from_secs(10),
                max: 10,
            };
        }

        Ok(rule)
    }

    // -------------------- Request Consumption --------------------

    /// Atomically checks and increments a rate-limit bucket.
    ///
    /// The mutex covers the entire read/decide/write operation, preventing
    /// concurrent requests from exceeding the configured maximum.
    ///
    /// Successful requests update the inactivity window. Rejected requests
    /// do not extend the lockout period.
    ///
    /// Returns `Ok(None)` when the request is allowed and consumed;
    /// `Ok(Some(seconds))` when rejected; `Err` if the mutex is poisoned.
    fn consume(&self, key: &str, rule: ResolvedRateLimitRule) -> Result<Option<u64>, &'static str> {
        let now = Instant::now();

        let mut entries = self
            .entries
            .lock()
            .map_err(|_| "Rate-limit storage lock is poisoned")?;

        prune_expired(&mut entries, now);

        match entries.get_mut(key) {
            None => {
                if entries.len() >= MEMORY_STORE_MAX_ENTRIES {
                    evict_oldest(&mut entries);
                }

                entries.insert(
                    key.to_owned(),
                    RateLimitEntry {
                        count: 1,
                        last_request: now,
                        window: rule.window,
                    },
                );

                Ok(None)
            }

            Some(entry) => {
                let elapsed = now.duration_since(entry.last_request);

                // ----- Reset inactive bucket
                if elapsed >= rule.window {
                    entry.count = 1;
                    entry.last_request = now;
                    entry.window = rule.window;

                    return Ok(None);
                }

                // ----- Reject requests exceeding the limit
                if entry.count >= rule.max {
                    return Ok(Some(retry_after(entry.last_request, rule.window, now)));
                }

                // ----- Consume request
                entry.count += 1;
                entry.last_request = now;
                entry.window = rule.window;

                Ok(None)
            }
        }
    }

    // -------------------- Path Normalization --------------------

    /// Normalizes a request path and strips the configured base path when it
    /// matches on a slash boundary.
    fn normalize_request_path(&self, request_path: &str) -> String {
        let path = request_path.split('?').next().unwrap_or(request_path);
        let path = normalize_path(path);

        if self.base_path.is_empty() {
            return path;
        }

        if path == self.base_path {
            return "/".to_owned();
        }

        if let Some(relative) = path.strip_prefix(&self.base_path)
            && relative.starts_with('/')
        {
            return relative.to_owned();
        }

        path
    }
}

// -------------------- Middleware --------------------

/// Enforces the configured rate limits for authentication requests.
///
/// Reads the [`RateLimiter`] registered in router application data. A missing
/// limiter produces an empty `500 Internal Server Error`. When the limiter is
/// disabled, the request is passed through without consuming a bucket.
/// Otherwise the request's current path and TCP peer IP are passed to
/// [`RateLimiter::check`]:
///
/// - allowed requests continue to `next` and any downstream error propagates;
/// - rejected requests receive `429 Too Many Requests` with a `Retry-After`
///   header containing the integer number of seconds and the JSON body
///   `{"message":"Too many requests. Please try again later."}`; and
/// - limiter errors are logged and produce an empty `500 Internal Server Error`.
///
/// Peer IP addresses are read from the request metadata; forwarded proxy
/// headers are never trusted.
#[tracing::instrument(target = "middleware::rate_limit::rate_limit", skip_all, err)]
pub async fn rate_limit(
    req: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    let Some(limiter) = req.app_data::<RateLimiter>() else {
        tracing::error!("RateLimiter is missing from router application data");
        return Ok(HttpResponse::InternalServerError().finish());
    };

    if !limiter.enabled() {
        return next.call(req, payload).await;
    }

    let path = req.path().to_owned();

    match limiter.check(req.peer_addr().map(|addr| addr.ip()), &path) {
        Ok(None) => next.call(req, payload).await,
        Ok(Some(retry_after)) => {
            tracing::debug!(retry_after, "Request rejected by rate limiter");

            let response = HttpResponse::TooManyRequests()
                .insert_header((RETRY_AFTER, retry_after))
                .json(serde_json::json!({
                    "message": "Too many requests. Please try again later."
                }));

            Ok(response)
        }
        Err(error) => {
            tracing::error!(error, "Rate limiter failed");

            Ok(HttpResponse::InternalServerError().finish())
        }
    }
}

// -------------------- Helpers --------------------

/// Removes entries whose inactivity window has expired.
fn prune_expired(entries: &mut HashMap<String, RateLimitEntry>, now: Instant) {
    entries.retain(|_, entry| now.duration_since(entry.last_request) < entry.window);
}

/// Evicts the entry with the oldest recorded request.
fn evict_oldest(entries: &mut HashMap<String, RateLimitEntry>) {
    if let Some(oldest_key) = entries
        .iter()
        .min_by_key(|(_, entry)| entry.last_request)
        .map(|(key, _)| key.clone())
    {
        entries.remove(&oldest_key);
    }
}

/// Calculates the remaining window duration, rounded up to whole seconds.
fn retry_after(last_request: Instant, window: Duration, now: Instant) -> u64 {
    let remaining = window.saturating_sub(now.duration_since(last_request));

    remaining
        .as_secs()
        .saturating_add(u64::from(remaining.subsec_nanos() > 0))
        .max(1)
}

/// Returns whether a path matches a prefix or one of its subpaths.
///
/// The slash boundary prevents `/sign-in-extra` from matching `/sign-in`.
fn matches_path_or_subpath(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

/// Normalizes an application base path.
fn normalize_base_path(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return String::new();
    }

    normalize_path(path)
}

/// Ensures a path starts with `/` and has no trailing slash,
/// except when the path is the root path.
fn normalize_path(path: &str) -> String {
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };

    if path.len() > 1 {
        path.trim_end_matches('/').to_owned()
    } else {
        path
    }
}
