//! Database persistence for Authr.
//!
//! This crate provides the database abstraction used by Authr and its
//! built-in database implementations.
//!

#[cfg(feature = "redb")]
pub mod redb;

#[cfg(any(feature = "mysql", feature = "postgres", feature = "sqlite"))]
pub mod diesel;
