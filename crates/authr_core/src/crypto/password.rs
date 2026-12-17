use std::sync::Arc;

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use rand::rngs::OsRng;

use crate::crypto::AuthrCryptoError;

/// Creates an Argon2id instance configured for password hashing.
///
/// The instance uses Argon2id (version `0x13`) with 19 MiB of memory
/// (`19 * 1024` KiB), two iterations, one lane, and the library's default
/// output length. Share one instance through an `Arc` across requests rather
/// than rebuilding it for each hash or verification.
///
/// The fixed parameters are always valid, so this function does not fail in
/// practice.
pub fn create_argon2() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("Invalid Argon2 parameters");

    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password using Argon2id and returns an encoded password-hash string.
///
/// A fresh random salt is generated from the operating system RNG for every
/// call, so hashing the same password repeatedly produces different encoded
/// strings. The work runs on Tokio's blocking thread pool, keeping the async
/// runtime responsive. This function hashes whatever password it is given;
/// length policy is the caller's responsibility.
///
/// # Errors
///
/// Returns [`AuthrCryptoError::PasswordHashing`] if Argon2 fails to produce a
/// hash or the blocking task cannot be completed. It does not return
/// [`AuthrCryptoError::PasswordVerification`] or
/// [`AuthrCryptoError::InvalidPasswordHash`].
///
/// # Example
///
/// ```no_run
/// use std::sync::Arc;
///
/// use authr_core::crypto::{create_argon2, hash_password};
///
/// # async fn run() -> Result<(), authr_core::crypto::AuthrCryptoError> {
/// let argon2 = Arc::new(create_argon2());
/// let hash = hash_password(argon2, "correct horse battery staple".into()).await?;
/// assert!(hash.starts_with("$argon2id$"));
/// # Ok(())
/// # }
/// ```
pub async fn hash_password(
    argon2: Arc<Argon2<'static>>,
    password: String,
) -> Result<String, AuthrCryptoError> {
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);

        argon2
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| AuthrCryptoError::PasswordHashing)
    })
    .await
    .map_err(|_| AuthrCryptoError::PasswordHashing)?
}

/// Verifies a password against an Argon2 password hash.
///
/// The encoded hash is parsed first, then verification runs on Tokio's
/// blocking thread pool using the supplied shared Argon2 instance.
///
/// # Returns
///
/// - `Ok(true)` when the password matches the stored hash;
/// - `Ok(false)` when the hash is valid but the password does not match;
/// - `Err(AuthrCryptoError::InvalidPasswordHash)` when `hash` is not a valid
///   Argon2 password-hash string; or
/// - `Err(AuthrCryptoError::PasswordVerification)` when the blocking task fails
///   or Argon2 returns an error other than a password mismatch.
///
/// # Example
///
/// ```no_run
/// use std::sync::Arc;
///
/// use authr_core::crypto::{create_argon2, hash_password, verify_password};
///
/// # async fn run() -> Result<(), authr_core::crypto::AuthrCryptoError> {
/// let argon2 = Arc::new(create_argon2());
/// let hash = hash_password(argon2.clone(), "correct horse battery staple".into()).await?;
/// assert!(verify_password(argon2, "correct horse battery staple".into(), hash).await?);
/// # Ok(())
/// # }
/// ```
pub async fn verify_password(
    argon2: Arc<Argon2<'static>>,
    password: String,
    hash: String,
) -> Result<bool, AuthrCryptoError> {
    tokio::task::spawn_blocking(move || {
        let parsed_hash =
            PasswordHash::new(&hash).map_err(|_| AuthrCryptoError::InvalidPasswordHash)?;

        match argon2.verify_password(password.as_bytes(), &parsed_hash) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => Ok(false),
            Err(_) => Err(AuthrCryptoError::PasswordVerification),
        }
    })
    .await
    .map_err(|_| AuthrCryptoError::PasswordVerification)?
}
