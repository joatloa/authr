//! Backend-independent HTTP integration for Authr, powered by Uniroute.
//!
//! The [`router::create_router`] function returns a Uniroute router containing
//! Authr's endpoints. Host it through any server adapter supported by
//! Uniroute; this crate does not own server startup.
//!
//! Individual handlers are also exposed through [`handlers`], allowing
//! applications to customize their HTTP API.
//!
//! The [`middleware`] module provides session-based authentication
//! middleware for protecting application routes, while [`error`] and
//! [`utils`] contain shared HTTP error handling and request utilities.

pub mod cookies;
pub mod error;
pub mod handlers;
pub mod middleware;
pub mod router;
pub mod utils;
