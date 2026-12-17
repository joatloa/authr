//! Cryptographic primitives used by Authr.
//!
//! This module provides the low-level operations needed to store credentials
//! and sensitive values safely. It does not implement authentication flows;
//! callers decide how to combine these primitives and how to store results.
//!
//! # Password Hashing
//!
//! [`create_argon2`] configures Argon2id with 19 MiB of memory, two
//! iterations, and one lane. [`hash_password`] and [`verify_password`] run
//! the CPU-intensive work on Tokio's blocking thread pool and accept the
//! shared `Arc<Argon2<'static>>` instance created by [`create_argon2`].
//!
//! # Derived Keys and Token Hashing
//!
//! [`AuthrSecrets::new`] derives three independent 32-byte subkeys from the
//! application secret using HKDF-SHA256:
//!
//! - a session key for HMAC-SHA256 session-token hashes;
//! - a signing key for HMAC-SHA256 verification-identifier hashes; and
//! - an encryption key for ChaCha20-Poly1305.
//!
//! Hashes are returned as 64-character lowercase hexadecimal strings.
//! Encryption uses a fresh random 96-bit nonce per value, binds the associated
//! data `authr:encryption:v1`, and encodes `nonce || ciphertext || tag` as
//! URL-safe base64 without padding behind the `enc:v1:` version prefix.
//!
//! # Random Tokens
//!
//! [`generate_random_token`] returns 32 bytes from the operating system's
//! cryptographically secure random number generator as a 64-character
//! lowercase hexadecimal string.
//!
//! # Errors
//!
//! Cryptographic failures are represented by [`AuthrCryptoError`]. The
//! [`AuthrSecrets`] methods that encrypt or decrypt return this error rather
//! than panicking on malformed stored values.

mod error;
mod password;
mod secrets;
mod token;

pub use error::AuthrCryptoError;
pub use password::{create_argon2, hash_password, verify_password};
pub use secrets::AuthrSecrets;
pub use token::generate_random_token;
