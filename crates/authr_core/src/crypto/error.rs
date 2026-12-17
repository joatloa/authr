use thiserror::Error;

/// Errors produced by Authr's cryptographic helpers.
///
/// These errors cover password hashing and verification, authenticated
/// encryption and decryption, and malformed stored ciphertext or password
/// hashes. A wrong password is not an error from
/// [`verify_password`](super::verify_password): it returns `Ok(false)`.
#[derive(Debug, Error)]
pub enum AuthrCryptoError {
    /// Symmetric encryption of a value failed.
    #[error("Encryption failed")]
    Encryption,

    /// Decryption of a value failed, including authentication-tag mismatch
    /// or decrypted bytes that were not valid UTF-8.
    #[error("Decryption failed")]
    Decryption,

    /// An encrypted value was malformed: it lacked the expected version
    /// prefix, was not valid URL-safe base64, or was shorter than the
    /// 12-byte nonce plus 16-byte authentication tag.
    #[error("Invalid encrypted value")]
    InvalidCiphertext,

    /// Argon2id password hashing failed, or the blocking hashing task could
    /// not be completed.
    #[error("Password hashing failed")]
    PasswordHashing,

    /// Password verification could not be completed because the blocking task
    /// failed or Argon2 returned an error other than a password mismatch.
    #[error("Password verification failed")]
    PasswordVerification,

    /// A stored password hash was not a valid Argon2 password-hash string.
    #[error("Invalid password hash")]
    InvalidPasswordHash,

    /// Hashing a session token or verification identifier failed.
    #[error("Token hashing failed")]
    TokenHashing,

    /// Verifying a session token or verification identifier failed.
    #[error("Token verification failed")]
    TokenVerification,
}
