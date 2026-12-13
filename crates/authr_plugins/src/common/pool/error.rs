use thiserror::Error;

use authr_core::crypto::AuthrCryptoError;

#[derive(Debug, Error)]
pub enum DatabaseOperationsError {
    /// The requested record does not exist.
    #[error("The requested record was not found")]
    NotFound,

    /// A record violates a uniqueness constraint.
    #[error("A record with the same unique value already exists")]
    Conflict,

    /// A record references another record that does not exist.
    #[error("The operation violates a database constraint")]
    ConstraintViolation,

    /// The connection pool could not provide a connection.
    #[error("Failed to acquire a database connection: {0}")]
    ConnectionPool(String),

    /// A migration failed.
    #[error("Database migration failed: {0}")]
    Migration(String),

    /// A stored value could not be converted into the expected Rust type.
    #[error("Invalid data returned by the database: {0}")]
    InvalidData(String),

    /// The supplied schema is invalid or malformed.
    #[error("Invalid schema: {0}")]
    InvalidSchema(String),

    /// Encryption or decryption of a persisted secret failed.
    #[error(transparent)]
    Crypto(#[from] AuthrCryptoError),

    /// A database query or transaction failed.
    #[error("Database operation failed: {0}")]
    Database(#[source] sqlx::Error),
}

impl From<sqlx::Error> for DatabaseOperationsError {
    fn from(error: sqlx::Error) -> Self {
        match &error {
            sqlx::Error::RowNotFound => Self::NotFound,
            sqlx::Error::Database(db_err) => {
                if db_err.is_unique_violation() {
                    Self::Conflict
                } else if db_err.is_foreign_key_violation() || db_err.is_check_violation() {
                    Self::ConstraintViolation
                } else {
                    Self::Database(error)
                }
            }
            _ => Self::Database(error),
        }
    }
}
