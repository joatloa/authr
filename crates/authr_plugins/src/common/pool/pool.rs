#[cfg(feature = "mysql")]
use sqlx::MySqlPool;
#[cfg(feature = "postgres")]
use sqlx::PgPool;
#[cfg(feature = "sqlite")]
use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};

use crate::common::DatabaseOperationsError;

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

impl SqlxPool {
    /// Closes the underlying connection pool.
    ///
    /// Closing the pool affects all clones of this `SqlxPool`, since they
    /// share the same underlying pool.
    pub async fn close(&self) {
        match self {
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => pool.close().await,

            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => pool.close().await,

            #[cfg(feature = "sqlite")]
            Self::Sqlite(pool) => pool.close().await,
        }
    }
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
