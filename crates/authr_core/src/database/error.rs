use thiserror::Error;

/// Errors that can occur while interacting with an authentication database.
#[derive(Debug, Error)]
pub enum AuthDatabaseError {
    /// The database connection could not be established or acquired.
    #[error("Database connection failed: {0}")]
    Connection(String),

    /// A database query failed.
    #[error("Database query failed: {0}")]
    Query(String),

    /// A referenced database record does not exist.
    #[error("Database record was not found")]
    NotFound,

    /// A database migration failed.
    #[error("Database migration failed: {0}")]
    Migration(String),

    /// A database record contains invalid data.
    #[error("Invalid database data: {0}")]
    InvalidData(String),

    /// The operation conflicts with an existing database record.
    #[error("Database operation conflicted with an existing record")]
    Conflict,

    /// A database constraint rejected the operation.
    #[error("Database constraint rejected the operation")]
    ConstraintViolation,
}
