use thiserror::Error;

#[cfg(feature = "mysql")]
use sqlx::MySqlPool;
#[cfg(feature = "postgres")]
use sqlx::PgPool;
#[cfg(feature = "sqlite")]
use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};

use authr_core::crypto::AuthrCryptoError;

/// Concrete connection pool supporting MySQL, PostgreSQL, and SQLite.
#[derive(Clone, Debug)]
pub enum SqlxPool {
    #[cfg(feature = "mysql")]
    Mysql(MySqlPool),
    #[cfg(feature = "postgres")]
    Postgres(PgPool),
    #[cfg(feature = "sqlite")]
    Sqlite(SqlitePool),
}

/// Creates a concrete pool for the given database URL.
pub async fn create_pool(database_url: &str) -> Result<SqlxPool, DatabaseOperationsError> {
    let lower = database_url.to_ascii_lowercase();

    // ----- MySQL
    if lower.starts_with("mysql://") || lower.starts_with("mariadb://") {
        #[cfg(feature = "mysql")]
        {
            let pool = MySqlPool::connect(database_url)
                .await
                .map_err(|error| DatabaseOperationsError::ConnectionPool(error.to_string()))?;

            return Ok(SqlxPool::Mysql(pool));
        }
        #[cfg(not(feature = "mysql"))]
        return Err(DatabaseOperationsError::ConnectionPool(
            "mysql feature is not enabled".to_owned(),
        ));
    }

    // ----- PostgreSQL
    if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
        #[cfg(feature = "postgres")]
        {
            let pool = PgPool::connect(database_url)
                .await
                .map_err(|error| DatabaseOperationsError::ConnectionPool(error.to_string()))?;

            return Ok(SqlxPool::Postgres(pool));
        }
        #[cfg(not(feature = "postgres"))]
        return Err(DatabaseOperationsError::ConnectionPool(
            "postgres feature is not enabled".to_owned(),
        ));
    }

    // ----- SQLite
    if lower.starts_with("sqlite:")
        || lower.ends_with(".db")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
    {
        #[cfg(feature = "sqlite")]
        {
            let pool = if lower.contains(":memory:") {
                SqlitePoolOptions::new()
                    .max_connections(1)
                    .connect(database_url)
                    .await
            } else {
                SqlitePool::connect(database_url).await
            }
            .map_err(|error| DatabaseOperationsError::ConnectionPool(error.to_string()))?;

            return Ok(SqlxPool::Sqlite(pool));
        }

        #[cfg(not(feature = "sqlite"))]
        return Err(DatabaseOperationsError::ConnectionPool(
            "sqlite feature is not enabled".to_owned(),
        ));
    }

    Err(DatabaseOperationsError::ConnectionPool(format!(
        "unsupported database URL scheme: {database_url}"
    )))
}

// -------------------- Operations Error --------------------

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
