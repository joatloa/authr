use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthrCryptoError {
    #[error("Encryption failed")]
    Encryption,

    #[error("Decryption failed")]
    Decryption,

    #[error("Invalid encrypted value")]
    InvalidCiphertext,

    #[error("Password hashing failed")]
    PasswordHashing,

    #[error("Password verification failed")]
    PasswordVerification,

    #[error("Invalid password hash")]
    InvalidPasswordHash,
}
