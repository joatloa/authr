//! Security middleware installed by Authr's router builder.
//!
//! The three modules share one purpose: make browser and network requests to
//! Authr endpoints safe without requiring each handler to repeat the checks.
//!
//! - [`csrf`] rejects cross-site unsafe requests using `Origin`, `Referer`,
//!   and Fetch Metadata headers, and exposes [`OriginValidationError`] plus
//!   [`validate_request_origin`] for callers that need the same validation.
//! - [`origin`] resolves the request's external origin from the configured
//!   [`BaseUrl`](crate::config::BaseUrl) and attaches it as [`RequestOrigin`]
//!   for generated links and callbacks.
//! - [`mod@rate_limit`] enforces the process-local [`RateLimiter`] buckets and
//!   returns `429 Too Many Requests` with a `Retry-After` header when a limit
//!   is exceeded.
//!
//! All middleware functions read their supporting types from Uniroute router
//! application data, which [`Authr::build`](crate::Authr::build) registers.
//! They are ordinary Uniroute middleware and return errors from downstream
//! handlers unchanged.

pub mod csrf;
pub mod origin;
pub mod rate_limit;

pub use csrf::*;
pub use origin::*;
pub use rate_limit::*;
