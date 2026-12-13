use std::sync::Arc;

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use rand::rngs::OsRng;

use crate::crypto::AuthrCryptoError;

/// Creates an Argon2id instance configured for password hashing.
pub fn create_argon2() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("Invalid Argon2 parameters");

    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password using Argon2id.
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
